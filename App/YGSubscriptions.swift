import CryptoKit
import Darwin
import Foundation
import OSLog

// MARK: - Proxy Delay Result

/// Unambiguous proxy delay measurement result (eliminates `[String: Int?]` double-optional deletion traps).
enum YGProxyDelay: Equatable, Sendable {
    case ms(Int)
    case timeout

    var milliseconds: Int? {
        if case .ms(let value) = self { return value }
        return nil
    }

    var isTimeout: Bool {
        if case .timeout = self { return true }
        return false
    }
}

// MARK: - Subscription Constants & Source

enum YGSubscriptionID {
    static let companyAssigned = "company-assigned"

    static func cloud(_ cloudID: String) -> String {
        "cloud:\(cloudID)"
    }

    static func local(_ uuid: UUID = UUID()) -> String {
        "local:\(uuid.uuidString.lowercased())"
    }
}

enum YGSubscriptionSource: String, Codable, Sendable {
    case companyAssigned
    case companyImported
    case localURL
    case localFile

    var displayLabel: String {
        switch self {
        case .companyAssigned: return "公司分配"
        case .companyImported: return "公司导入"
        case .localURL: return "远程订阅"
        case .localFile: return "本地文件"
        }
    }

    var isCompanyManaged: Bool {
        self == .companyAssigned || self == .companyImported
    }

    var isDeletable: Bool {
        self == .localURL || self == .localFile
    }

    var isRefreshable: Bool {
        self == .localURL
    }
}

// MARK: - Subscription Usage

struct YGSubscriptionUsage: Codable, Equatable, Sendable {
    var uploadBytes: UInt64
    var downloadBytes: UInt64
    var totalBytes: UInt64
    var expireAt: Date?

    init(
        uploadBytes: UInt64 = 0,
        downloadBytes: UInt64 = 0,
        totalBytes: UInt64 = 0,
        expireAt: Date? = nil
    ) {
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
        self.totalBytes = totalBytes
        self.expireAt = expireAt
    }

    var usedBytes: UInt64 {
        let (sum, overflow) = uploadBytes.addingReportingOverflow(downloadBytes)
        return overflow ? UInt64.max : sum
    }

    var remainingBytes: UInt64 {
        totalBytes > usedBytes ? totalBytes - usedBytes : 0
    }

    var hasQuota: Bool {
        totalBytes > 0
    }

    var usageFraction: Double {
        guard totalBytes > 0 else { return 0 }
        return min(1.0, max(0.0, Double(usedBytes) / Double(totalBytes)))
    }

    var isExpired: Bool {
        guard let expireAt else { return false }
        return expireAt < Date()
    }

    /// Parses a Clash `Subscription-Userinfo` response header, e.g.:
    /// `upload=12345; download=67890; total=107374182400; expire=1767225600`
    static func parse(headerValue: String?) -> YGSubscriptionUsage? {
        guard let raw = headerValue?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }

        var upload: UInt64 = 0
        var download: UInt64 = 0
        var total: UInt64 = 0
        var expireAt: Date? = nil
        var matchedAny = false

        let parts = raw.split(whereSeparator: { $0 == ";" || $0 == "," })
        for part in parts {
            let trimmed = part.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let eq = trimmed.firstIndex(of: "=") else { continue }
            let key = trimmed[..<eq].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let val = trimmed[trimmed.index(after: eq)...].trimmingCharacters(in: .whitespacesAndNewlines)
            guard !val.isEmpty else { continue }

            switch key {
            case "upload":
                if let parsed = parseNonNegativeUInt64(val) {
                    upload = parsed
                    matchedAny = true
                }
            case "download":
                if let parsed = parseNonNegativeUInt64(val) {
                    download = parsed
                    matchedAny = true
                }
            case "total":
                if let parsed = parseNonNegativeUInt64(val) {
                    total = parsed
                    matchedAny = true
                }
            case "expire":
                if let seconds = Double(val), seconds.isFinite {
                    matchedAny = true
                    expireAt = seconds > 0 ? Date(timeIntervalSince1970: seconds) : nil
                }
            default:
                continue
            }
        }

        guard matchedAny else { return nil }
        return YGSubscriptionUsage(
            uploadBytes: upload,
            downloadBytes: download,
            totalBytes: total,
            expireAt: expireAt
        )
    }

    static func formatBytes(_ bytes: UInt64) -> String {
        let kb: Double = 1024
        let mb = kb * 1024
        let gb = mb * 1024
        let tb = gb * 1024
        let value = Double(bytes)

        if value >= tb {
            return String(format: "%.2f TB", value / tb)
        } else if value >= gb {
            let num = value / gb
            return num >= 100 ? String(format: "%.0f GB", num) : String(format: "%.2f GB", num)
        } else if value >= mb {
            let num = value / mb
            return num >= 100 ? String(format: "%.0f MB", num) : String(format: "%.1f MB", num)
        } else if value >= kb {
            return String(format: "%.0f KB", value / kb)
        } else {
            return "\(bytes) B"
        }
    }

    var formattedUsageSummary: String {
        if totalBytes > 0 {
            return "\(Self.formatBytes(usedBytes)) / \(Self.formatBytes(totalBytes))"
        }
        if usedBytes > 0 {
            return "已用 \(Self.formatBytes(usedBytes))"
        }
        return ""
    }

    var formattedExpireDate: String? {
        guard let expireAt else { return nil }
        return Self.expireDateFormatter.string(from: expireAt)
    }

    /// Configured once and only read afterwards; `DateFormatter.string(from:)` is thread-safe.
    private static let expireDateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .autoupdatingCurrent
        formatter.dateFormat = "yyyy-MM-dd"
        return formatter
    }()

    private static let uint64UpperBoundDouble: Double = 18446744073709551616.0 // 2^64

    private static func parseNonNegativeUInt64(_ text: String) -> UInt64? {
        if let exact = UInt64(text) {
            return exact
        }
        if let asDouble = Double(text), asDouble.isFinite, asDouble >= 0 {
            let rounded = asDouble.rounded()
            if rounded >= uint64UpperBoundDouble {
                return UInt64.max
            }
            return UInt64(rounded)
        }
        return nil
    }
}

// MARK: - Subscription Record

struct YGSubscriptionRecord: Codable, Identifiable, Equatable, Sendable {
    var id: String
    var name: String
    var source: YGSubscriptionSource
    var cloudID: String?
    var sourceURL: String?
    var fetchViaProxy: Bool
    var contentHash: String
    var proxyCount: Int
    var groupCount: Int
    var ruleCount: Int
    var usage: YGSubscriptionUsage?
    var updatedAt: Date
    var yamlFileName: String?

    enum CodingKeys: String, CodingKey {
        case id, name, source, cloudID, sourceURL, fetchViaProxy
        case contentHash, proxyCount, groupCount, ruleCount
        case usage, updatedAt, yamlFileName
    }

    init(
        id: String,
        name: String,
        source: YGSubscriptionSource,
        cloudID: String? = nil,
        sourceURL: String? = nil,
        fetchViaProxy: Bool = false,
        contentHash: String = "",
        proxyCount: Int = 0,
        groupCount: Int = 0,
        ruleCount: Int = 0,
        usage: YGSubscriptionUsage? = nil,
        updatedAt: Date = Date(),
        yamlFileName: String? = nil
    ) {
        self.id = id
        self.name = name
        self.source = source
        self.cloudID = cloudID
        self.sourceURL = sourceURL
        self.fetchViaProxy = fetchViaProxy
        self.contentHash = contentHash
        self.proxyCount = proxyCount
        self.groupCount = groupCount
        self.ruleCount = ruleCount
        self.usage = usage
        self.updatedAt = updatedAt
        self.yamlFileName = yamlFileName
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(String.self, forKey: .id)
        self.name = try container.decodeIfPresent(String.self, forKey: .name) ?? "未命名订阅"
        self.source = try container.decodeIfPresent(YGSubscriptionSource.self, forKey: .source) ?? .localFile
        self.cloudID = try container.decodeIfPresent(String.self, forKey: .cloudID)
        self.sourceURL = try container.decodeIfPresent(String.self, forKey: .sourceURL)
        self.fetchViaProxy = try container.decodeIfPresent(Bool.self, forKey: .fetchViaProxy) ?? false
        self.contentHash = try container.decodeIfPresent(String.self, forKey: .contentHash) ?? ""
        self.proxyCount = try container.decodeIfPresent(Int.self, forKey: .proxyCount) ?? 0
        self.groupCount = try container.decodeIfPresent(Int.self, forKey: .groupCount) ?? 0
        self.ruleCount = try container.decodeIfPresent(Int.self, forKey: .ruleCount) ?? 0
        self.usage = try container.decodeIfPresent(YGSubscriptionUsage.self, forKey: .usage)
        self.updatedAt = try container.decodeIfPresent(Date.self, forKey: .updatedAt) ?? Date()
        self.yamlFileName = try container.decodeIfPresent(String.self, forKey: .yamlFileName)
    }

    var isCompanyAssigned: Bool {
        id == YGSubscriptionID.companyAssigned || source == .companyAssigned
    }
}

// MARK: - Persisted App State (YGProxyGroupCategory is defined in YGYAMLImporter.swift)

struct YGAppPersistedState: Codable, Equatable, Sendable {
    var activeSubscriptionID: String = YGSubscriptionID.companyAssigned
    var groupSelections: [String: [String: String]] = [:]
    var wasConnected: Bool = false
    var lastPage: String = "概览"
    var lastSettingsTab: String = "通用"
    var collapsedGroups: [String: [String]] = [:]
    var proxyCategoryFilter: String = YGProxyGroupCategory.all.rawValue
    var proxySortMode: String = "default"
    var subscriptions: [YGSubscriptionRecord] = []

    enum CodingKeys: String, CodingKey {
        case activeSubscriptionID
        case groupSelections
        case wasConnected
        case lastPage
        case lastSettingsTab
        case collapsedGroups
        case proxyCategoryFilter
        case proxySortMode
        case subscriptions
    }

    init(
        activeSubscriptionID: String = YGSubscriptionID.companyAssigned,
        groupSelections: [String: [String: String]] = [:],
        wasConnected: Bool = false,
        lastPage: String = "概览",
        lastSettingsTab: String = "通用",
        collapsedGroups: [String: [String]] = [:],
        proxyCategoryFilter: String = YGProxyGroupCategory.all.rawValue,
        proxySortMode: String = "default",
        subscriptions: [YGSubscriptionRecord] = []
    ) {
        self.activeSubscriptionID = activeSubscriptionID
        self.groupSelections = groupSelections
        self.wasConnected = wasConnected
        self.lastPage = lastPage
        self.lastSettingsTab = lastSettingsTab
        self.collapsedGroups = collapsedGroups
        self.proxyCategoryFilter = proxyCategoryFilter
        self.proxySortMode = proxySortMode
        self.subscriptions = subscriptions
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.activeSubscriptionID = try container.decodeIfPresent(String.self, forKey: .activeSubscriptionID)
            ?? YGSubscriptionID.companyAssigned
        self.groupSelections = try container.decodeIfPresent([String: [String: String]].self, forKey: .groupSelections)
            ?? [:]
        self.wasConnected = try container.decodeIfPresent(Bool.self, forKey: .wasConnected) ?? false
        self.lastPage = try container.decodeIfPresent(String.self, forKey: .lastPage) ?? "概览"
        self.lastSettingsTab = try container.decodeIfPresent(String.self, forKey: .lastSettingsTab) ?? "通用"
        self.collapsedGroups = try container.decodeIfPresent([String: [String]].self, forKey: .collapsedGroups) ?? [:]
        self.proxyCategoryFilter = try container.decodeIfPresent(String.self, forKey: .proxyCategoryFilter)
            ?? YGProxyGroupCategory.all.rawValue
        self.proxySortMode = try container.decodeIfPresent(String.self, forKey: .proxySortMode) ?? "default"
        self.subscriptions = try container.decodeIfPresent([YGSubscriptionRecord].self, forKey: .subscriptions) ?? []
    }
}

// MARK: - Subscription Errors

enum YGSubscriptionError: LocalizedError, Equatable, Sendable {
    case invalidURL
    case emptyName
    case subscriptionNotFound
    case notRefreshable
    case cannotModifyCompanySubscription
    case fileTooLarge
    case httpError(Int)
    case networkFailure(String)
    case storageFailure(String)

    var errorDescription: String? {
        switch self {
        case .invalidURL:
            return "订阅链接无效，请输入以 http:// 或 https:// 开头的完整地址。"
        case .emptyName:
            return "订阅名称不能为空。"
        case .subscriptionNotFound:
            return "找不到指定的订阅。"
        case .notRefreshable:
            return "只有远程 URL 订阅支持拉取更新。"
        case .cannotModifyCompanySubscription:
            return "公司统一分配或导入的订阅不可在本地修改或删除。"
        case .fileTooLarge:
            return "订阅内容体积超过 16 MB 上限，已取消导入。"
        case .httpError(let status):
            return "拉取远程订阅失败（HTTP \(status)），请检查链接或网络。"
        case .networkFailure(let detail):
            return detail
        case .storageFailure(let detail):
            return detail
        }
    }
}

// MARK: - Cloud Reconciliation Result

struct YGCloudSubscriptionFailure: Equatable, Sendable {
    let cloudID: String
    let name: String
    let reason: String
}

struct YGCloudSubscriptionReconcileResult: Equatable, Sendable {
    let changed: Bool
    let activeSubRevoked: Bool
    let activeSubUpdated: Bool
    let activeSubRequiresReconnect: Bool
    let failedSubscriptions: [YGCloudSubscriptionFailure]
}

// MARK: - Subscription Store

@MainActor
final class YGSubscriptionStore {
    nonisolated static let log = Logger(subsystem: "com.winjay.personalvpn", category: "Subscriptions")

    private struct CachedParseEntry {
        let contentHash: String
        let result: YGYAMLSubscriptionParseResult
    }

    /// On-disk parse cache (`Caches/parsed-sub-<hash>.json`) so cold launches skip the Ruby parser.
    private struct ParsedDiskCacheEnvelope: Codable {
        let version: Int
        let appBuild: String
        let contentHash: String
        let result: YGYAMLSubscriptionParseResult
    }

    private nonisolated static let parsedDiskCacheVersion = 1

    private final class StateDiskWriter: @unchecked Sendable {
        private static let ioQueue = DispatchQueue(
            label: "com.winjay.personalvpn.subscription-state-io",
            qos: .utility
        )

        private let lock = NSLock()
        private let baseDirectoryURL: URL
        private let stateFileURL: URL
        private let debounceInterval: TimeInterval
        private var pendingState: YGAppPersistedState?
        private var pendingWorkItem: DispatchWorkItem?
        private var generation: UInt64 = 0

        init(baseDirectoryURL: URL, stateFileURL: URL, debounceInterval: TimeInterval = 0.25) {
            self.baseDirectoryURL = baseDirectoryURL
            self.stateFileURL = stateFileURL
            self.debounceInterval = debounceInterval
        }

        deinit {
            cancelPending()
        }

        func schedule(_ snapshot: YGAppPersistedState) {
            lock.lock()
            pendingWorkItem?.cancel()
            generation &+= 1
            let expectedGeneration = generation
            pendingState = snapshot
            let item = DispatchWorkItem { [weak self] in
                self?.performDebouncedWrite(expectedGeneration: expectedGeneration)
            }
            pendingWorkItem = item
            lock.unlock()

            Self.ioQueue.asyncAfter(deadline: .now() + debounceInterval, execute: item)
        }

        func writeNow(_ snapshot: YGAppPersistedState) throws {
            lock.lock()
            pendingWorkItem?.cancel()
            pendingWorkItem = nil
            pendingState = nil
            generation &+= 1
            lock.unlock()

            try Self.ioQueue.sync {
                try Self.persist(snapshot, baseDirectoryURL: baseDirectoryURL, stateFileURL: stateFileURL)
            }
        }

        func flushSync() {
            lock.lock()
            pendingWorkItem?.cancel()
            pendingWorkItem = nil
            let snapshot = pendingState
            pendingState = nil
            generation &+= 1
            lock.unlock()

            Self.ioQueue.sync {
                guard let snapshot else { return }
                do {
                    try Self.persist(snapshot, baseDirectoryURL: baseDirectoryURL, stateFileURL: stateFileURL)
                } catch {
                    YGSubscriptionStore.log.error(
                        "failed to flush pending app-state.json: \(error.localizedDescription, privacy: .public)"
                    )
                }
            }
        }

        func cancelPending() {
            lock.lock()
            pendingWorkItem?.cancel()
            pendingWorkItem = nil
            pendingState = nil
            generation &+= 1
            lock.unlock()
        }

        private func performDebouncedWrite(expectedGeneration: UInt64) {
            lock.lock()
            guard generation == expectedGeneration, let snapshot = pendingState else {
                lock.unlock()
                return
            }
            pendingState = nil
            pendingWorkItem = nil
            lock.unlock()

            do {
                try Self.persist(snapshot, baseDirectoryURL: baseDirectoryURL, stateFileURL: stateFileURL)
            } catch {
                YGSubscriptionStore.log.error(
                    "failed to save debounced app-state.json: \(error.localizedDescription, privacy: .public)"
                )
            }
        }

        private static func persist(
            _ state: YGAppPersistedState,
            baseDirectoryURL: URL,
            stateFileURL: URL
        ) throws {
            try YGSubscriptionStore.ensureDirectory(baseDirectoryURL)
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            let data = try encoder.encode(state)
            try YGSubscriptionStore.atomicWritePrivateFile(data, to: stateFileURL)
        }
    }

    let baseDirectoryURL: URL
    let stateFileURL: URL
    let subscriptionsDirectoryURL: URL
    let parsedCacheDirectoryURL: URL

    private(set) var state: YGAppPersistedState
    private var parseCache: [String: CachedParseEntry] = [:]
    private let diskWriter: StateDiskWriter

    init(baseDirectoryURL: URL? = nil) {
        let fm = FileManager.default
        let resolvedBase = baseDirectoryURL ?? {
            let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? fm.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support", isDirectory: true)
            return appSupport.appendingPathComponent("YG VPN", isDirectory: true)
        }()
        self.baseDirectoryURL = resolvedBase
        self.stateFileURL = resolvedBase.appendingPathComponent("app-state.json", isDirectory: false)
        self.subscriptionsDirectoryURL = resolvedBase.appendingPathComponent("Subscriptions", isDirectory: true)
        if baseDirectoryURL == nil, let caches = fm.urls(for: .cachesDirectory, in: .userDomainMask).first {
            self.parsedCacheDirectoryURL = caches.appendingPathComponent("YG VPN", isDirectory: true)
        } else {
            self.parsedCacheDirectoryURL = resolvedBase.appendingPathComponent("Caches", isDirectory: true)
        }
        self.diskWriter = StateDiskWriter(baseDirectoryURL: resolvedBase, stateFileURL: self.stateFileURL)
        self.state = Self.readStateFile(at: self.stateFileURL)
    }

    // MARK: - State Persistence

    @discardableResult
    func loadState() -> YGAppPersistedState {
        diskWriter.cancelPending()
        let loaded = Self.readStateFile(at: stateFileURL)
        self.state = loaded
        return loaded
    }

    func saveState(_ newState: YGAppPersistedState? = nil) throws {
        if let newState {
            self.state = newState
        }
        try diskWriter.writeNow(self.state)
    }

    /// Synchronously flushes any pending debounced state snapshot to disk before app termination.
    @MainActor
    func flushPendingStateSync() {
        diskWriter.flushSync()
    }

    func updateState(_ mutate: (inout YGAppPersistedState) -> Void) {
        mutate(&state)
        do {
            try saveState()
        } catch {
            Self.log.error("failed to save app-state.json: \(error.localizedDescription, privacy: .public)")
        }
    }

    private func updateStateDebounced(_ mutate: (inout YGAppPersistedState) -> Void) {
        mutate(&state)
        diskWriter.schedule(state)
    }

    func setActiveSubscription(_ id: String) {
        let resolved: String
        if id == YGSubscriptionID.companyAssigned || state.subscriptions.contains(where: { $0.id == id }) {
            resolved = id
        } else {
            resolved = YGSubscriptionID.companyAssigned
        }
        guard state.activeSubscriptionID != resolved else { return }
        updateState { $0.activeSubscriptionID = resolved }
    }

    func setGroupSelection(subscriptionID: String, group: String, proxy: String) {
        guard !subscriptionID.isEmpty, !group.isEmpty, !proxy.isEmpty else { return }
        if state.groupSelections[subscriptionID]?[group] == proxy {
            return
        }
        updateStateDebounced { state in
            var map = state.groupSelections[subscriptionID] ?? [:]
            map[group] = proxy
            state.groupSelections[subscriptionID] = map
        }
    }

    func savedGroupSelections(for subscriptionID: String) -> [String: String] {
        state.groupSelections[subscriptionID] ?? [:]
    }

    func setWasConnected(_ connected: Bool) {
        guard state.wasConnected != connected else { return }
        updateState { $0.wasConnected = connected }
    }

    func setLastNavigation(page: String? = nil, settingsTab: String? = nil) {
        let pageChanged = page != nil && state.lastPage != page
        let tabChanged = settingsTab != nil && state.lastSettingsTab != settingsTab
        guard pageChanged || tabChanged else { return }
        updateStateDebounced { state in
            if let page {
                state.lastPage = page
            }
            if let settingsTab {
                state.lastSettingsTab = settingsTab
            }
        }
    }

    func setCollapsedGroups(_ groups: [String], for subscriptionID: String) {
        let normalized = Array(Set(groups)).sorted()
        if state.collapsedGroups[subscriptionID] == normalized {
            return
        }
        updateStateDebounced { state in
            if normalized.isEmpty {
                state.collapsedGroups.removeValue(forKey: subscriptionID)
            } else {
                state.collapsedGroups[subscriptionID] = normalized
            }
        }
    }

    func setProxyViewOptions(categoryFilter: String? = nil, sortMode: String? = nil) {
        let filterChanged = categoryFilter != nil && state.proxyCategoryFilter != categoryFilter
        let sortChanged = sortMode != nil && state.proxySortMode != sortMode
        guard filterChanged || sortChanged else { return }
        updateStateDebounced { state in
            if let categoryFilter {
                state.proxyCategoryFilter = categoryFilter
            }
            if let sortMode {
                state.proxySortMode = sortMode
            }
        }
    }

    // MARK: - Subscription Queries & Cache

    func subscription(id: String) -> YGSubscriptionRecord? {
        state.subscriptions.first(where: { $0.id == id })
    }

    func orderedSubscriptions(
        companyNodeCount: Int,
        companyUsage: YGSubscriptionUsage? = nil
    ) -> [YGSubscriptionRecord] {
        let companyAssignedRecord = YGSubscriptionRecord(
            id: YGSubscriptionID.companyAssigned,
            name: "公司分配",
            source: .companyAssigned,
            cloudID: nil,
            sourceURL: nil,
            fetchViaProxy: false,
            contentHash: "",
            proxyCount: max(0, companyNodeCount),
            groupCount: 0,
            ruleCount: 0,
            usage: companyUsage,
            updatedAt: Date.distantPast,
            yamlFileName: nil
        )
        let companyImported = state.subscriptions.filter { $0.source == .companyImported }
        let localImported = state.subscriptions.filter { $0.source == .localURL || $0.source == .localFile }
        return [companyAssignedRecord] + companyImported + localImported
    }

    func loadSubscriptionYAML(for id: String) -> Data? {
        guard let record = subscription(id: id),
              let url = yamlFileURL(for: record.yamlFileName),
              FileManager.default.fileExists(atPath: url.path) else {
            return nil
        }
        return try? Data(contentsOf: url)
    }

    func cachedParsedSubscription(for id: String) -> YGYAMLSubscriptionParseResult? {
        guard let record = subscription(id: id),
              let cached = parseCache[id],
              cached.contentHash == record.contentHash else {
            return nil
        }
        return cached.result
    }

    func parsedSubscription(
        for id: String,
        scriptURL: URL? = nil
    ) async throws -> YGYAMLSubscriptionParseResult {
        guard let record = subscription(id: id) else {
            throw YGSubscriptionError.subscriptionNotFound
        }
        if let cached = parseCache[id], cached.contentHash == record.contentHash {
            return cached.result
        }
        guard let fileURL = yamlFileURL(for: record.yamlFileName),
              FileManager.default.fileExists(atPath: fileURL.path) else {
            throw YGSubscriptionError.storageFailure("本地订阅文件已丢失，请重新导入或刷新订阅。")
        }
        if let diskParsed = await diskCachedParsed(contentHash: record.contentHash) {
            parseCache[id] = CachedParseEntry(contentHash: record.contentHash, result: diskParsed)
            return diskParsed
        }
        let parsed = try await YGYAMLImporter.parseSubscription(at: fileURL, scriptURL: scriptURL)
        rememberParsed(parsed, id: id, contentHash: record.contentHash)
        return parsed
    }

    func invalidateCache(for id: String? = nil) {
        if let id {
            parseCache.removeValue(forKey: id)
        } else {
            parseCache.removeAll()
        }
    }

    // MARK: - Cloud Reconciliation

    @discardableResult
    func reconcileCloudSubscriptions(
        _ payloads: [YGCloudSubscriptionPayload],
        liveGroupSelections: [String: String] = [:],
        runningActiveSubscription: (id: String, parsed: YGYAMLSubscriptionParseResult)? = nil,
        scriptURL: URL? = nil
    ) async -> YGCloudSubscriptionReconcileResult {
        let existingCloudByID = Dictionary(
            uniqueKeysWithValues: state.subscriptions
                .filter { $0.source == .companyImported }
                .map { ($0.id, $0) }
        )
        let preservedLocal = state.subscriptions.filter { $0.source == .localURL || $0.source == .localFile }

        var nextCloud: [YGSubscriptionRecord] = []
        var seenIDs = Set<String>()
        var activeSubUpdated = false
        var activeSubRequiresReconnect = false
        var failedSubscriptions: [YGCloudSubscriptionFailure] = []

        for payload in payloads {
            let cleanCloudID = payload.id.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !cleanCloudID.isEmpty,
                  !cleanCloudID.contains("/"),
                  !cleanCloudID.contains("..") else {
                continue
            }
            let recordID = YGSubscriptionID.cloud(cleanCloudID)
            guard seenIDs.insert(recordID).inserted else { continue }

            let existing = existingCloudByID[recordID]
            let existingFileExists: Bool = {
                guard let name = existing?.yamlFileName,
                      let url = yamlFileURL(for: name) else { return false }
                return FileManager.default.fileExists(atPath: url.path)
            }()

            let cleanName = Self.cleanDisplayName(payload.name, fallback: "公司订阅")
            let rawData = Data(payload.rawYaml.utf8)
            guard !rawData.isEmpty, rawData.count <= YGYAMLImporter.maxInputBytes else {
                let reason = rawData.isEmpty ? "订阅 YAML 内容为空" : "订阅 YAML 体积超过 16 MB 上限"
                failedSubscriptions.append(YGCloudSubscriptionFailure(cloudID: cleanCloudID, name: cleanName, reason: reason))
                if let existing, existingFileExists {
                    Self.log.error("cloud subscription id=\(cleanCloudID, privacy: .public) payload empty or oversized; keeping existing local cache")
                    nextCloud.append(existing)
                }
                continue
            }

            let trimmedPayloadHash = payload.contentHash.trimmingCharacters(in: .whitespacesAndNewlines)
            let computedHash: String
            if trimmedPayloadHash.isEmpty {
                computedHash = await Task.detached(priority: .utility) {
                    YGSubscriptionStore.sha256Hex(rawData)
                }.value
            } else {
                computedHash = trimmedPayloadHash
            }

            let usage: YGSubscriptionUsage? = {
                let expireDate = YGAuthClient.parseISO8601(payload.expireAt)
                if payload.uploadBytes == 0 && payload.downloadBytes == 0 && payload.totalBytes == 0 && expireDate == nil {
                    return nil
                }
                return YGSubscriptionUsage(
                    uploadBytes: payload.uploadBytes,
                    downloadBytes: payload.downloadBytes,
                    totalBytes: payload.totalBytes,
                    expireAt: expireDate
                )
            }()
            let parsedUpdatedAt = YGAuthClient.parseISO8601(payload.updatedAt)

            if let existing, existing.contentHash == computedHash, existingFileExists {
                let record = YGSubscriptionRecord(
                    id: recordID,
                    name: cleanName,
                    source: .companyImported,
                    cloudID: cleanCloudID,
                    sourceURL: nil,
                    fetchViaProxy: false,
                    contentHash: computedHash,
                    proxyCount: existing.proxyCount > 0 ? existing.proxyCount : payload.proxyCount,
                    groupCount: existing.groupCount > 0 ? existing.groupCount : payload.groupCount,
                    ruleCount: existing.ruleCount > 0 ? existing.ruleCount : payload.ruleCount,
                    usage: usage,
                    updatedAt: parsedUpdatedAt ?? existing.updatedAt,
                    yamlFileName: existing.yamlFileName
                )
                nextCloud.append(record)
                continue
            }

            // New or updated cloud subscription: validate YAML, write 0600 file, cache parsed result.
            do {
                let isActiveUpdate = (state.activeSubscriptionID == recordID && existing?.contentHash != computedHash)
                var previousParsedForActive: YGYAMLSubscriptionParseResult?
                if isActiveUpdate {
                    if let running = runningActiveSubscription, running.id == recordID {
                        previousParsedForActive = running.parsed
                    } else if let existing,
                              let cached = parseCache[recordID],
                              cached.contentHash == existing.contentHash {
                        previousParsedForActive = cached.result
                    } else if existingFileExists,
                              let existing,
                              let diskParsed = await diskCachedParsed(contentHash: existing.contentHash) {
                        previousParsedForActive = diskParsed
                    } else if existingFileExists,
                              let oldFileURL = yamlFileURL(for: existing?.yamlFileName) {
                        previousParsedForActive = try? await YGYAMLImporter.parseSubscription(
                            at: oldFileURL,
                            scriptURL: scriptURL
                        )
                    }
                }

                let parsed = try await YGYAMLImporter.parseSubscriptionData(
                    rawData,
                    fileName: "\(cleanName).yaml",
                    scriptURL: scriptURL
                )
                let fileName = existing?.yamlFileName ?? Self.makeSafeYAMLFileName(prefix: "cloud", seed: cleanCloudID)
                try writeSubscriptionYAML(rawData, fileName: fileName)
                rememberParsed(parsed, id: recordID, contentHash: computedHash)

                if isActiveUpdate && state.activeSubscriptionID == recordID {
                    activeSubUpdated = true
                    activeSubRequiresReconnect = Self.subscriptionUpdateRequiresReconnect(
                        previous: previousParsedForActive,
                        updated: parsed,
                        savedSelections: savedGroupSelections(for: recordID),
                        liveGroupSelections: liveGroupSelections
                    )
                }

                let record = YGSubscriptionRecord(
                    id: recordID,
                    name: cleanName,
                    source: .companyImported,
                    cloudID: cleanCloudID,
                    sourceURL: nil,
                    fetchViaProxy: false,
                    contentHash: computedHash,
                    proxyCount: parsed.proxies.count,
                    groupCount: parsed.proxyGroups.count,
                    ruleCount: parsed.rawRules.count,
                    usage: usage,
                    updatedAt: parsedUpdatedAt ?? existing?.updatedAt ?? Date(),
                    yamlFileName: fileName
                )
                nextCloud.append(record)
            } catch {
                failedSubscriptions.append(
                    YGCloudSubscriptionFailure(
                        cloudID: cleanCloudID,
                        name: cleanName,
                        reason: error.localizedDescription
                    )
                )
                if let existing, existingFileExists {
                    Self.log.error("cloud subscription id=\(cleanCloudID, privacy: .public) failed validation; preserving existing local copy: \(error.localizedDescription, privacy: .public)")
                    nextCloud.append(existing)
                } else {
                    Self.log.error("skipping invalid cloud subscription id=\(cleanCloudID, privacy: .public): \(error.localizedDescription, privacy: .public)")
                }
                continue
            }
        }

        // Remove orphaned cloud YAML files and cache entries.
        let nextCloudIDSet = Set(nextCloud.map(\.id))
        let removedCloudRecords = existingCloudByID.values.filter { !nextCloudIDSet.contains($0.id) }
        for removed in removedCloudRecords {
            removeYAMLFile(named: removed.yamlFileName)
            parseCache.removeValue(forKey: removed.id)
            state.groupSelections.removeValue(forKey: removed.id)
            state.collapsedGroups.removeValue(forKey: removed.id)
        }

        let previousSubscriptions = state.subscriptions
        let combined = nextCloud + preservedLocal

        // Never override user's activeSubscriptionID unless their active cloud subscription was revoked/removed.
        let activeWasCloud = existingCloudByID[state.activeSubscriptionID] != nil
            || state.activeSubscriptionID.hasPrefix("cloud:")
        let activeSubRevoked = activeWasCloud && !nextCloudIDSet.contains(state.activeSubscriptionID)
        if activeSubRevoked {
            state.activeSubscriptionID = YGSubscriptionID.companyAssigned
        }

        let changed = (combined != previousSubscriptions) || activeSubRevoked
        state.subscriptions = combined
        if changed {
            do {
                try saveState()
            } catch {
                Self.log.error("failed to save app-state.json after cloud subscription sync: \(error.localizedDescription, privacy: .public)")
            }
        }

        return YGCloudSubscriptionReconcileResult(
            changed: changed,
            activeSubRevoked: activeSubRevoked,
            activeSubUpdated: activeSubUpdated,
            activeSubRequiresReconnect: activeSubRequiresReconnect,
            failedSubscriptions: failedSubscriptions
        )
    }

    /// Evaluates whether updating an active subscription from `previous` to `updated` actually affects
    /// the user's currently active outbound nodes/groups or routing rules and therefore requires restarting Mihomo.
    ///
    /// Pure airport status/traffic pseudo-node renames (e.g. `2.00 G | 500.00 G`, `Traffic Reset: ...`)
    /// or changes limited to unselected proxies return `false` so live Google/browser sessions stay intact.
    nonisolated static func subscriptionUpdateRequiresReconnect(
        previous: YGYAMLSubscriptionParseResult?,
        updated: YGYAMLSubscriptionParseResult,
        savedSelections: [String: String],
        liveGroupSelections: [String: String] = [:]
    ) -> Bool {
        guard let previous else { return true }
        guard previous.primaryGroupName == updated.primaryGroupName else { return true }
        guard (previous.ruleProvidersYAML ?? "") == (updated.ruleProvidersYAML ?? "") else { return true }
        guard previous.rawRules == updated.rawRules else { return true }

        let builtinActions: Set<String> = [
            "DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE"
        ]
        func isBuiltin(_ name: String) -> Bool {
            builtinActions.contains(name.trimmingCharacters(in: .whitespacesAndNewlines).uppercased())
        }

        let oldProxiesByName = Dictionary(uniqueKeysWithValues: previous.proxies.map { ($0.proxyName, $0) })
        let newProxiesByName = Dictionary(uniqueKeysWithValues: updated.proxies.map { ($0.proxyName, $0) })
        let oldGroupsByName = Dictionary(uniqueKeysWithValues: previous.proxyGroups.map { ($0.name, $0) })
        let newGroupsByName = Dictionary(uniqueKeysWithValues: updated.proxyGroups.map { ($0.name, $0) })
        let oldGroupNames = previous.proxyGroupNames
        let providersChanged = (previous.proxyProvidersYAML ?? "") != (updated.proxyProvidersYAML ?? "")

        func isStaticProxyUnchanged(_ proxyName: String) -> Bool {
            guard let oldProxy = oldProxiesByName[proxyName],
                  let newProxy = newProxiesByName[proxyName] else {
                return false
            }
            return oldProxy.type == newProxy.type
                && oldProxy.server == newProxy.server
                && oldProxy.port == newProxy.port
                && oldProxy.proxyYAML == newProxy.proxyYAML
        }

        func groupContainsMember(_ group: YGYAMLProxyGroup, member: String) -> Bool {
            if group.proxies.contains(member) {
                return true
            }
            if group.hasIncludeAll {
                return newProxiesByName[member] != nil || newGroupsByName[member] != nil || isBuiltin(member)
            }
            return false
        }

        func firstNonInfoMember(in group: YGYAMLProxyGroup) -> String? {
            if let real = group.proxies.first(where: { member in
                oldGroupNames.contains(member) || isBuiltin(member) || !YGMihomoEngine.isAirportInfoProxyName(member)
            }) {
                return real
            }
            return group.proxies.first
        }

        var effectiveSelections: [String: String] = [:]
        for (group, proxy) in savedSelections {
            let trimmed = proxy.trimmingCharacters(in: .whitespacesAndNewlines)
            if !group.isEmpty, !trimmed.isEmpty {
                effectiveSelections[group] = trimmed
            }
        }
        for (group, proxy) in liveGroupSelections {
            let trimmed = proxy.trimmingCharacters(in: .whitespacesAndNewlines)
            if !group.isEmpty, !trimmed.isEmpty {
                effectiveSelections[group] = trimmed
            }
        }

        var queue: [String] = []
        var queued = Set<String>()
        func enqueueGroup(_ name: String) {
            if !name.isEmpty, oldGroupsByName[name] != nil, queued.insert(name).inserted {
                queue.append(name)
            }
        }

        enqueueGroup(previous.primaryGroupName)
        if let googleGroup = YGMihomoEngine.electGoogleAuthGroupName(in: previous) {
            enqueueGroup(googleGroup)
        }
        for groupName in effectiveSelections.keys {
            enqueueGroup(groupName)
        }
        for group in previous.proxyGroups where YGMihomoEngine.isGoogleEcosystemGroupName(group.name) {
            enqueueGroup(group.name)
        }

        var cursor = 0
        while cursor < queue.count {
            let groupName = queue[cursor]
            cursor += 1

            guard let oldGroup = oldGroupsByName[groupName] else { continue }
            guard let newGroup = newGroupsByName[groupName] else {
                return true
            }
            let oldType = oldGroup.type.lowercased()
            let newType = newGroup.type.lowercased()
            if oldType != newType {
                return true
            }

            if oldType == "select" || oldType == "selector" {
                let activeTarget: String?
                if let explicit = effectiveSelections[groupName], !explicit.isEmpty {
                    activeTarget = explicit
                } else {
                    activeTarget = firstNonInfoMember(in: oldGroup)
                }
                guard let target = activeTarget, !target.isEmpty else {
                    if oldGroup.hasIncludeAll && providersChanged {
                        return true
                    }
                    continue
                }
                if isBuiltin(target) {
                    if !groupContainsMember(newGroup, member: target) {
                        return true
                    }
                    continue
                }
                if oldGroupsByName[target] != nil {
                    if !groupContainsMember(newGroup, member: target) {
                        return true
                    }
                    enqueueGroup(target)
                    continue
                }
                if oldProxiesByName[target] != nil {
                    // Ignore pseudo info node if it was somehow first in an unselected group.
                    if YGMihomoEngine.isAirportInfoProxyName(target) && effectiveSelections[groupName] == nil {
                        continue
                    }
                    guard groupContainsMember(newGroup, member: target),
                          isStaticProxyUnchanged(target) else {
                        return true
                    }
                    continue
                }
                // Dynamic member (e.g. from proxy-providers).
                if providersChanged {
                    return true
                }
            } else {
                // Automatic strategy group (fallback / url-test / load-balance / smart / relay).
                if oldGroup.hasIncludeAll && providersChanged {
                    return true
                }
                if oldType != "relay" {
                    let activeNow = (liveGroupSelections[groupName] ?? savedSelections[groupName])?
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                    if let activeNow, !activeNow.isEmpty {
                        if isBuiltin(activeNow) {
                            if !groupContainsMember(newGroup, member: activeNow) {
                                return true
                            }
                        } else if oldGroupsByName[activeNow] != nil {
                            if !groupContainsMember(newGroup, member: activeNow) {
                                return true
                            }
                            enqueueGroup(activeNow)
                        } else if oldProxiesByName[activeNow] != nil {
                            guard groupContainsMember(newGroup, member: activeNow),
                                  isStaticProxyUnchanged(activeNow) else {
                                return true
                            }
                        } else if providersChanged {
                            return true
                        }
                        continue
                    }

                    // No live selection yet (e.g. load-balance or sync arriving before first live probe):
                    // avoid false-positive full reconnects when idle/unselected nodes are renamed, added, or removed.
                    // Only require reconnect if none of the previous real members survived intact.
                    let realMembers = oldGroup.proxies.filter { member in
                        oldGroupNames.contains(member) || isBuiltin(member) || !YGMihomoEngine.isAirportInfoProxyName(member)
                    }
                    guard !realMembers.isEmpty else {
                        continue
                    }
                    let hasNonBuiltinRealMember = realMembers.contains { member in
                        !isBuiltin(member) && (oldProxiesByName[member] != nil || oldGroupsByName[member] != nil)
                    }
                    var hasSurvivingProxy = false
                    var hasSurvivingBuiltin = false
                    var survivingSubgroups: [String] = []
                    for member in realMembers {
                        if isBuiltin(member) {
                            if groupContainsMember(newGroup, member: member) {
                                hasSurvivingBuiltin = true
                            }
                        } else if oldProxiesByName[member] != nil {
                            if groupContainsMember(newGroup, member: member) && isStaticProxyUnchanged(member) {
                                hasSurvivingProxy = true
                            }
                        } else if oldGroupsByName[member] != nil {
                            if groupContainsMember(newGroup, member: member) && newGroupsByName[member] != nil {
                                survivingSubgroups.append(member)
                            }
                        }
                    }
                    if hasSurvivingProxy || (!hasNonBuiltinRealMember && hasSurvivingBuiltin) {
                        continue
                    }
                    if !survivingSubgroups.isEmpty {
                        for subgroup in survivingSubgroups {
                            enqueueGroup(subgroup)
                        }
                        continue
                    }
                    if !oldGroup.hasIncludeAll {
                        return true
                    }
                    continue
                }

                // Relay chains require every real hop to remain present and unchanged.
                let realMembers = oldGroup.proxies.filter { member in
                    oldGroupNames.contains(member) || isBuiltin(member) || !YGMihomoEngine.isAirportInfoProxyName(member)
                }
                for member in realMembers {
                    if isBuiltin(member) {
                        if !groupContainsMember(newGroup, member: member) {
                            return true
                        }
                    } else if oldGroupsByName[member] != nil {
                        if !groupContainsMember(newGroup, member: member) {
                            return true
                        }
                        enqueueGroup(member)
                    } else if oldProxiesByName[member] != nil {
                        guard groupContainsMember(newGroup, member: member),
                              isStaticProxyUnchanged(member) else {
                            return true
                        }
                    }
                }
            }
        }

        return false
    }

    /// Removes all company-imported cloud subscriptions on sign-out while keeping local subscriptions intact.
    /// Returns true if the active subscription was a company-imported subscription that got cleared.
    @discardableResult
    func clearCloudSubscriptions() -> Bool {
        let cloudRecords = state.subscriptions.filter { $0.source == .companyImported }
        let removedActive = state.activeSubscriptionID.hasPrefix("cloud:")
        guard !cloudRecords.isEmpty || removedActive else { return false }

        for record in cloudRecords {
            removeYAMLFile(named: record.yamlFileName)
            parseCache.removeValue(forKey: record.id)
            state.groupSelections.removeValue(forKey: record.id)
            state.collapsedGroups.removeValue(forKey: record.id)
        }
        state.subscriptions.removeAll { $0.source == .companyImported }
        if removedActive {
            state.activeSubscriptionID = YGSubscriptionID.companyAssigned
        }
        do {
            try saveState()
        } catch {
            Self.log.error("failed to save app-state.json after clearing cloud subscriptions: \(error.localizedDescription, privacy: .public)")
        }
        return removedActive
    }

    // MARK: - Local & Remote Subscription Management

    func importLocalFile(
        at url: URL,
        customName: String? = nil,
        scriptURL: URL? = nil
    ) async throws -> YGSubscriptionRecord {
        let (rawData, hash) = try await Task.detached(priority: .userInitiated) { () throws -> (Data, String) in
            let fm = FileManager.default
            var isDirectory: ObjCBool = false
            guard fm.fileExists(atPath: url.path, isDirectory: &isDirectory), !isDirectory.boolValue else {
                throw YGSubscriptionError.storageFailure("无法读取所选订阅文件。")
            }
            if let attrs = try? fm.attributesOfItem(atPath: url.path),
               let size = (attrs[.size] as? NSNumber)?.int64Value,
               size > Int64(YGYAMLImporter.maxInputBytes) {
                throw YGSubscriptionError.fileTooLarge
            }

            let data: Data
            do {
                data = try Data(contentsOf: url)
            } catch {
                throw YGSubscriptionError.storageFailure("读取本地订阅文件失败：\(error.localizedDescription)")
            }
            guard data.count <= YGYAMLImporter.maxInputBytes else {
                throw YGSubscriptionError.fileTooLarge
            }
            return (data, YGSubscriptionStore.sha256Hex(data))
        }.value

        let defaultBaseName = url.deletingPathExtension().lastPathComponent
        let resolvedName = Self.cleanDisplayName(customName, fallback: Self.cleanDisplayName(defaultBaseName, fallback: "本地订阅"))
        let parsed = try await YGYAMLImporter.parseSubscriptionData(
            rawData,
            fileName: url.lastPathComponent,
            scriptURL: scriptURL
        )

        let id = YGSubscriptionID.local()
        let fileName = Self.makeSafeYAMLFileName(prefix: "local", seed: UUID().uuidString)
        try writeSubscriptionYAML(rawData, fileName: fileName)
        rememberParsed(parsed, id: id, contentHash: hash)

        let record = YGSubscriptionRecord(
            id: id,
            name: resolvedName,
            source: .localFile,
            cloudID: nil,
            sourceURL: nil,
            fetchViaProxy: false,
            contentHash: hash,
            proxyCount: parsed.proxies.count,
            groupCount: parsed.proxyGroups.count,
            ruleCount: parsed.rawRules.count,
            usage: nil,
            updatedAt: Date(),
            yamlFileName: fileName
        )
        state.subscriptions.append(record)
        try saveState()
        return record
    }

    func importRemoteURL(
        _ urlString: String,
        name: String? = nil,
        viaProxyPort: Int? = nil,
        scriptURL: URL? = nil
    ) async throws -> YGSubscriptionRecord {
        let validatedURL = try Self.validateRemoteURL(urlString)
        let fetched = try await Self.fetchRemoteSubscription(url: validatedURL, viaProxyPort: viaProxyPort)
        let inferredName = fetched.suggestedName
            ?? validatedURL.host
            ?? "远程订阅"
        let resolvedName = Self.cleanDisplayName(name, fallback: Self.cleanDisplayName(inferredName, fallback: "远程订阅"))

        let parsed = try await YGYAMLImporter.parseSubscriptionData(
            fetched.data,
            fileName: "\(resolvedName).yaml",
            scriptURL: scriptURL
        )

        let id = YGSubscriptionID.local()
        let hash = await Task.detached(priority: .userInitiated) {
            YGSubscriptionStore.sha256Hex(fetched.data)
        }.value
        let fileName = Self.makeSafeYAMLFileName(prefix: "local", seed: UUID().uuidString)
        try writeSubscriptionYAML(fetched.data, fileName: fileName)
        rememberParsed(parsed, id: id, contentHash: hash)

        let record = YGSubscriptionRecord(
            id: id,
            name: resolvedName,
            source: .localURL,
            cloudID: nil,
            sourceURL: validatedURL.absoluteString,
            fetchViaProxy: viaProxyPort != nil,
            contentHash: hash,
            proxyCount: parsed.proxies.count,
            groupCount: parsed.proxyGroups.count,
            ruleCount: parsed.rawRules.count,
            usage: fetched.usage,
            updatedAt: Date(),
            yamlFileName: fileName
        )
        state.subscriptions.append(record)
        try saveState()
        return record
    }

    func refreshRemoteSubscription(
        id: String,
        viaProxyPort: Int? = nil,
        scriptURL: URL? = nil
    ) async throws -> YGSubscriptionRecord {
        guard let index = state.subscriptions.firstIndex(where: { $0.id == id }) else {
            throw YGSubscriptionError.subscriptionNotFound
        }
        let existing = state.subscriptions[index]
        guard existing.source == .localURL, let rawURL = existing.sourceURL else {
            throw YGSubscriptionError.notRefreshable
        }

        let validatedURL = try Self.validateRemoteURL(rawURL)
        let fetched = try await Self.fetchRemoteSubscription(url: validatedURL, viaProxyPort: viaProxyPort)
        let parsed = try await YGYAMLImporter.parseSubscriptionData(
            fetched.data,
            fileName: "\(existing.name).yaml",
            scriptURL: scriptURL
        )

        let hash = await Task.detached(priority: .userInitiated) {
            YGSubscriptionStore.sha256Hex(fetched.data)
        }.value
        let fileName = existing.yamlFileName ?? Self.makeSafeYAMLFileName(prefix: "local", seed: UUID().uuidString)
        try writeSubscriptionYAML(fetched.data, fileName: fileName)
        rememberParsed(parsed, id: id, contentHash: hash)

        guard let currentIndex = state.subscriptions.firstIndex(where: { $0.id == id }) else {
            throw YGSubscriptionError.subscriptionNotFound
        }
        var updated = state.subscriptions[currentIndex]
        updated.contentHash = hash
        updated.proxyCount = parsed.proxies.count
        updated.groupCount = parsed.proxyGroups.count
        updated.ruleCount = parsed.rawRules.count
        if let freshUsage = fetched.usage {
            updated.usage = freshUsage
        }
        updated.updatedAt = Date()
        updated.yamlFileName = fileName
        if viaProxyPort != nil {
            updated.fetchViaProxy = true
        }
        state.subscriptions[currentIndex] = updated
        try saveState()
        return updated
    }

    func renameSubscription(id: String, name: String) throws {
        guard id != YGSubscriptionID.companyAssigned else {
            throw YGSubscriptionError.cannotModifyCompanySubscription
        }
        guard let index = state.subscriptions.firstIndex(where: { $0.id == id }) else {
            throw YGSubscriptionError.subscriptionNotFound
        }
        guard !state.subscriptions[index].source.isCompanyManaged else {
            throw YGSubscriptionError.cannotModifyCompanySubscription
        }
        let cleaned = Self.cleanDisplayName(name, fallback: "")
        guard !cleaned.isEmpty else {
            throw YGSubscriptionError.emptyName
        }
        state.subscriptions[index].name = cleaned
        try saveState()
    }

    @discardableResult
    func deleteLocalSubscription(id: String) throws -> Bool {
        guard id != YGSubscriptionID.companyAssigned else {
            throw YGSubscriptionError.cannotModifyCompanySubscription
        }
        guard let index = state.subscriptions.firstIndex(where: { $0.id == id }) else {
            throw YGSubscriptionError.subscriptionNotFound
        }
        let record = state.subscriptions[index]
        guard record.source.isDeletable else {
            throw YGSubscriptionError.cannotModifyCompanySubscription
        }

        state.subscriptions.remove(at: index)
        removeYAMLFile(named: record.yamlFileName)
        parseCache.removeValue(forKey: id)
        state.groupSelections.removeValue(forKey: id)
        state.collapsedGroups.removeValue(forKey: id)

        let removedActive = state.activeSubscriptionID == id
        if removedActive {
            state.activeSubscriptionID = YGSubscriptionID.companyAssigned
        }
        try saveState()
        return removedActive
    }

    // MARK: - Private File & Network Helpers

    private func yamlFileURL(for fileName: String?) -> URL? {
        guard let fileName = fileName?.trimmingCharacters(in: .whitespacesAndNewlines),
              !fileName.isEmpty,
              !fileName.contains("/"),
              !fileName.contains("\\"),
              !fileName.contains("..") else {
            return nil
        }
        return subscriptionsDirectoryURL.appendingPathComponent(fileName, isDirectory: false)
    }

    private func writeSubscriptionYAML(_ data: Data, fileName: String) throws {
        try Self.ensureDirectory(baseDirectoryURL)
        try Self.ensureDirectory(subscriptionsDirectoryURL)
        guard let destination = yamlFileURL(for: fileName) else {
            throw YGSubscriptionError.storageFailure("订阅文件名无效。")
        }
        try Self.atomicWritePrivateFile(data, to: destination)
    }

    private func rememberParsed(_ parsed: YGYAMLSubscriptionParseResult, id: String, contentHash: String) {
        parseCache[id] = CachedParseEntry(contentHash: contentHash, result: parsed)
        guard let url = Self.parsedDiskCacheURL(directory: parsedCacheDirectoryURL, contentHash: contentHash) else { return }
        Task.detached(priority: .utility) {
            YGSubscriptionStore.writeParsedDiskCache(parsed, contentHash: contentHash, to: url)
        }
    }

    private func diskCachedParsed(contentHash: String) async -> YGYAMLSubscriptionParseResult? {
        guard let url = Self.parsedDiskCacheURL(directory: parsedCacheDirectoryURL, contentHash: contentHash) else { return nil }
        return await Task.detached(priority: .userInitiated) {
            YGSubscriptionStore.readParsedDiskCache(at: url, contentHash: contentHash)
        }.value
    }

    private nonisolated static var currentAppBuild: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""
    }

    private nonisolated static func parsedDiskCacheURL(directory: URL, contentHash: String) -> URL? {
        let safeHash = String(contentHash.filter { $0.isASCII && ($0.isLetter || $0.isNumber) }.prefix(128))
        guard !safeHash.isEmpty else { return nil }
        return directory.appendingPathComponent("parsed-sub-\(safeHash).json", isDirectory: false)
    }

    /// Returns nil on miss; a corrupt or stale (format/build/hash mismatch) file is deleted.
    private nonisolated static func readParsedDiskCache(at url: URL, contentHash: String) -> YGYAMLSubscriptionParseResult? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        if let envelope = try? JSONDecoder().decode(ParsedDiskCacheEnvelope.self, from: data),
           envelope.version == parsedDiskCacheVersion,
           envelope.appBuild == currentAppBuild,
           envelope.contentHash == contentHash {
            return envelope.result
        }
        try? FileManager.default.removeItem(at: url)
        return nil
    }

    /// Best effort: atomic 0600 write, failures ignored.
    private nonisolated static func writeParsedDiskCache(
        _ result: YGYAMLSubscriptionParseResult,
        contentHash: String,
        to url: URL
    ) {
        let envelope = ParsedDiskCacheEnvelope(
            version: parsedDiskCacheVersion,
            appBuild: currentAppBuild,
            contentHash: contentHash,
            result: result
        )
        guard let data = try? JSONEncoder().encode(envelope) else { return }
        try? ensureDirectory(url.deletingLastPathComponent())
        try? atomicWritePrivateFile(data, to: url)
    }

    private func removeYAMLFile(named fileName: String?) {
        guard let url = yamlFileURL(for: fileName) else { return }
        try? FileManager.default.removeItem(at: url)
    }

    private nonisolated static func ensureDirectory(_ url: URL) throws {
        let fm = FileManager.default
        if !fm.fileExists(atPath: url.path) {
            try fm.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        }
        _ = Darwin.chmod(url.path, mode_t(0o700))
    }

    private nonisolated static func atomicWritePrivateFile(_ data: Data, to destination: URL) throws {
        let fm = FileManager.default
        let dir = destination.deletingLastPathComponent()
        let tempURL = dir.appendingPathComponent(".\(destination.lastPathComponent).\(UUID().uuidString).tmp", isDirectory: false)
        guard fm.createFile(atPath: tempURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
            throw YGSubscriptionError.storageFailure("无法创建临时存储文件。")
        }
        do {
            try data.write(to: tempURL, options: [])
            _ = Darwin.chmod(tempURL.path, mode_t(0o600))
            if fm.fileExists(atPath: destination.path) {
                _ = try fm.replaceItemAt(destination, withItemAt: tempURL)
            } else {
                try fm.moveItem(at: tempURL, to: destination)
            }
            _ = Darwin.chmod(destination.path, mode_t(0o600))
        } catch {
            try? fm.removeItem(at: tempURL)
            throw YGSubscriptionError.storageFailure("保存订阅数据失败：\(error.localizedDescription)")
        }
    }

    private static func readStateFile(at url: URL) -> YGAppPersistedState {
        guard FileManager.default.fileExists(atPath: url.path),
              let data = try? Data(contentsOf: url) else {
            return YGAppPersistedState()
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            if let text = try? container.decode(String.self) {
                if let date = YGAuthClient.parseISO8601(text) {
                    return date
                }
                throw DecodingError.dataCorruptedError(
                    in: container,
                    debugDescription: "Invalid ISO8601 date string: \(text)"
                )
            }
            let timestamp = try container.decode(Double.self)
            return Date(timeIntervalSinceReferenceDate: timestamp)
        }
        if let decoded = try? decoder.decode(YGAppPersistedState.self, from: data) {
            return decoded
        }
        return YGAppPersistedState()
    }

    private static func makeSafeYAMLFileName(prefix: String, seed: String) -> String {
        let hashPrefix = sha256Hex(Data(seed.utf8)).prefix(16)
        return "\(prefix)-\(hashPrefix).yaml"
    }

    private nonisolated static func sha256Hex(_ data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private static func cleanDisplayName(_ raw: String?, fallback: String) -> String {
        guard let raw else { return fallback }
        let cleaned = raw
            .unicodeScalars
            .filter { $0.value >= 0x20 && $0.value != 0x7F }
            .map(String.init)
            .joined()
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? fallback : String(cleaned.prefix(80))
    }

    private nonisolated static func validateRemoteURL(_ raw: String) throws -> URL {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = components.host, !host.isEmpty,
              let url = components.url else {
            throw YGSubscriptionError.invalidURL
        }
        return url
    }

    struct RemoteFetchResult: Sendable {
        let data: Data
        let usage: YGSubscriptionUsage?
        let suggestedName: String?
    }

    nonisolated static func makeSubscriptionSessionConfiguration(proxyPort: Int?) -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 20
        config.timeoutIntervalForResource = 30
        config.waitsForConnectivity = false
        config.httpMaximumConnectionsPerHost = 2

        if let port = proxyPort, (1...65535).contains(port) {
            config.connectionProxyDictionary = [
                "HTTPEnable": 1,
                "HTTPProxy": "127.0.0.1",
                "HTTPPort": port,
                "HTTPSEnable": 1,
                "HTTPSProxy": "127.0.0.1",
                "HTTPSPort": port
            ]
        } else {
            config.connectionProxyDictionary = [:]
        }
        return config
    }

    private nonisolated static func shouldFallbackRemoteFetch(for error: Error) -> Bool {
        if error is CancellationError {
            return false
        }
        if let urlError = error as? URLError, urlError.code == .cancelled {
            return false
        }
        if let subError = error as? YGSubscriptionError {
            switch subError {
            case .httpError(let status):
                return !(400...499).contains(status)
            case .networkFailure:
                return true
            case .fileTooLarge, .invalidURL, .emptyName, .subscriptionNotFound,
                 .notRefreshable, .cannotModifyCompanySubscription, .storageFailure:
                return false
            }
        }
        if error is YGYAMLImportError {
            return false
        }
        return true
    }

    nonisolated static func fetchRemoteSubscription(
        url: URL,
        viaProxyPort: Int?,
        preferProxy: Bool = true,
        maxBytes: Int = YGYAMLImporter.maxInputBytes,
        sessionFactory: (@Sendable (Int?) -> URLSession)? = nil
    ) async throws -> RemoteFetchResult {
        let validPort = viaProxyPort.flatMap { (1...65535).contains($0) ? $0 : nil }
        let attempts: [Int?]
        if let port = validPort {
            attempts = preferProxy ? [port, nil] : [nil, port]
        } else {
            attempts = [nil]
        }

        var lastError: Error?
        for (index, proxyPort) in attempts.enumerated() {
            if Task.isCancelled {
                throw CancellationError()
            }
            do {
                return try await fetchRemoteSubscriptionOnce(
                    url: url,
                    proxyPort: proxyPort,
                    maxBytes: maxBytes,
                    sessionFactory: sessionFactory
                )
            } catch {
                if error is CancellationError {
                    throw error
                }
                lastError = error
                let hasNextAttempt = index + 1 < attempts.count
                if hasNextAttempt && shouldFallbackRemoteFetch(for: error) {
                    continue
                }
                throw error
            }
        }
        throw lastError ?? YGSubscriptionError.networkFailure("无法连接订阅服务器，请检查网络或尝试通过代理拉取。")
    }

    private nonisolated static func fetchRemoteSubscriptionOnce(
        url: URL,
        proxyPort: Int?,
        maxBytes: Int,
        sessionFactory: (@Sendable (Int?) -> URLSession)?
    ) async throws -> RemoteFetchResult {
        let session = sessionFactory?(proxyPort) ?? URLSession(configuration: makeSubscriptionSessionConfiguration(proxyPort: proxyPort))
        var didSucceed = false
        defer {
            if didSucceed {
                session.finishTasksAndInvalidate()
            } else {
                session.invalidateAndCancel()
            }
        }

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.timeoutInterval = 20
        // Identify as Clash/Mihomo client so subscription endpoints return Clash YAML format.
        request.setValue("clash-verge/v2.0.0 mihomo/1.19", forHTTPHeaderField: "User-Agent")
        request.setValue("application/yaml, text/yaml, text/plain, */*", forHTTPHeaderField: "Accept")

        let bytes: URLSession.AsyncBytes
        let response: URLResponse
        do {
            (bytes, response) = try await session.bytes(for: request)
        } catch is CancellationError {
            throw CancellationError()
        } catch let urlError as URLError {
            if urlError.code == .cancelled || Task.isCancelled {
                throw CancellationError()
            }
            if urlError.code == .timedOut {
                throw YGSubscriptionError.networkFailure("拉取远程订阅超时，可尝试开启「通过代理拉取」后重试。")
            }
            throw YGSubscriptionError.networkFailure("无法连接订阅服务器，请检查网络或尝试通过代理拉取。")
        } catch {
            throw YGSubscriptionError.networkFailure("拉取远程订阅失败：\(error.localizedDescription)")
        }

        guard let http = response as? HTTPURLResponse else {
            bytes.task.cancel()
            throw YGSubscriptionError.networkFailure("订阅服务器返回了无效响应。")
        }
        guard (200...299).contains(http.statusCode) else {
            bytes.task.cancel()
            throw YGSubscriptionError.httpError(http.statusCode)
        }
        if http.expectedContentLength > Int64(maxBytes) {
            bytes.task.cancel()
            throw YGSubscriptionError.fileTooLarge
        }

        var data = Data()
        if http.expectedContentLength > 0 && http.expectedContentLength <= Int64(maxBytes) {
            data.reserveCapacity(Int(http.expectedContentLength))
        } else {
            data.reserveCapacity(min(maxBytes, 64 * 1024))
        }
        var chunk: [UInt8] = []
        chunk.reserveCapacity(16 * 1024)

        do {
            for try await byte in bytes {
                if Task.isCancelled {
                    bytes.task.cancel()
                    throw CancellationError()
                }
                if data.count + chunk.count >= maxBytes {
                    bytes.task.cancel()
                    throw YGSubscriptionError.fileTooLarge
                }
                chunk.append(byte)
                if chunk.count >= 16 * 1024 {
                    data.append(contentsOf: chunk)
                    chunk.removeAll(keepingCapacity: true)
                }
            }
            if !chunk.isEmpty {
                data.append(contentsOf: chunk)
            }
        } catch let subError as YGSubscriptionError {
            throw subError
        } catch is CancellationError {
            throw CancellationError()
        } catch let urlError as URLError {
            if urlError.code == .cancelled || Task.isCancelled {
                throw CancellationError()
            }
            if urlError.code == .timedOut {
                throw YGSubscriptionError.networkFailure("拉取远程订阅超时，可尝试开启「通过代理拉取」后重试。")
            }
            throw YGSubscriptionError.networkFailure("无法连接订阅服务器，请检查网络或尝试通过代理拉取。")
        } catch {
            throw YGSubscriptionError.networkFailure("拉取远程订阅失败：\(error.localizedDescription)")
        }

        guard !data.isEmpty else {
            throw YGYAMLImportError.emptyContent
        }

        didSucceed = true
        let userInfoHeader = http.value(forHTTPHeaderField: "Subscription-Userinfo")
        let usage = YGSubscriptionUsage.parse(headerValue: userInfoHeader)
        let contentDisposition = http.value(forHTTPHeaderField: "Content-Disposition")
        let suggestedName = parseContentDispositionName(contentDisposition)

        return RemoteFetchResult(
            data: data,
            usage: usage,
            suggestedName: suggestedName
        )
    }

    private nonisolated static func parseContentDispositionName(_ header: String?) -> String? {
        guard let header = header?.trimmingCharacters(in: .whitespacesAndNewlines),
              !header.isEmpty else {
            return nil
        }

        // Prefer RFC 5987 `filename*=UTF-8''...`
        let segments = header.split(separator: ";").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        var fallbackFilename: String?

        for segment in segments {
            let lower = segment.lowercased()
            if lower.hasPrefix("filename*=") {
                var value = String(segment.dropFirst("filename*=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if value.hasPrefix("\""), value.hasSuffix("\""), value.count >= 2 {
                    value = String(value.dropFirst().dropLast())
                }
                if let range = value.range(of: "''") {
                    let encoded = String(value[range.upperBound...])
                    if let decoded = encoded.removingPercentEncoding {
                        if let cleaned = normalizeSuggestedSubscriptionName(decoded) {
                            return cleaned
                        }
                    }
                } else if let decoded = value.removingPercentEncoding,
                          let cleaned = normalizeSuggestedSubscriptionName(decoded) {
                    return cleaned
                }
            } else if lower.hasPrefix("filename=") {
                var value = String(segment.dropFirst("filename=".count)).trimmingCharacters(in: .whitespacesAndNewlines)
                if value.hasPrefix("\""), value.hasSuffix("\""), value.count >= 2 {
                    value = String(value.dropFirst().dropLast())
                }
                let decoded = value.removingPercentEncoding ?? value
                fallbackFilename = normalizeSuggestedSubscriptionName(decoded)
            }
        }

        return fallbackFilename
    }

    private nonisolated static func normalizeSuggestedSubscriptionName(_ raw: String) -> String? {
        let baseName = URL(fileURLWithPath: raw).lastPathComponent
        var trimmed = baseName.trimmingCharacters(in: .whitespacesAndNewlines)
        for suffix in [".yaml", ".yml", ".txt", ".conf"] {
            if trimmed.lowercased().hasSuffix(suffix) && trimmed.count > suffix.count {
                trimmed = String(trimmed.dropLast(suffix.count))
                break
            }
        }
        let cleaned = trimmed
            .unicodeScalars
            .filter { $0.value >= 0x20 && $0.value != 0x7F }
            .map(String.init)
            .joined()
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? nil : String(cleaned.prefix(80))
    }
}

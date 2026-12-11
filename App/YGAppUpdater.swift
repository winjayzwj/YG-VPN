import AppKit
import CryptoKit
import Foundation
import SwiftUI

// MARK: - SemVer + Build Version Comparator

enum YGAppVersionComparator {
    struct ParsedVersion: Equatable {
        let numbers: [Int]
        let prerelease: String?

        init(_ raw: String) {
            let trimmed = raw
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .replacingOccurrences(of: #"^[vV]"#, with: "", options: .regularExpression)
            let parts = trimmed.split(separator: "-", maxSplits: 1, omittingEmptySubsequences: false)
            let core = String(parts.first ?? "")
            let nums = core.split(separator: ".").map { Int($0) ?? 0 }
            self.numbers = nums.isEmpty ? [0] : nums
            if parts.count > 1 {
                let pre = String(parts[1]).trimmingCharacters(in: .whitespacesAndNewlines)
                self.prerelease = pre.isEmpty ? nil : pre
            } else {
                self.prerelease = nil
            }
        }
    }

    static func compare(
        _ lhsVersion: String,
        build lhsBuild: Int,
        to rhsVersion: String,
        build rhsBuild: Int
    ) -> ComparisonResult {
        let lhs = ParsedVersion(lhsVersion)
        let rhs = ParsedVersion(rhsVersion)
        let maxCount = max(lhs.numbers.count, rhs.numbers.count)
        for idx in 0..<maxCount {
            let l = idx < lhs.numbers.count ? lhs.numbers[idx] : 0
            let r = idx < rhs.numbers.count ? rhs.numbers[idx] : 0
            if l != r {
                return l < r ? .orderedAscending : .orderedDescending
            }
        }

        // Stable release > prerelease of the same numeric tuple (e.g. 1.0.3 > 1.0.3-beta.1)
        switch (lhs.prerelease, rhs.prerelease) {
        case (nil, .some):
            return .orderedDescending
        case (.some, nil):
            return .orderedAscending
        case let (.some(lp), .some(rp)) where lp != rp:
            return lp.localizedStandardCompare(rp)
        default:
            break
        }

        if lhsBuild != rhsBuild {
            return lhsBuild < rhsBuild ? .orderedAscending : .orderedDescending
        }
        return .orderedSame
    }

    static func isNewer(
        remoteVersion: String,
        remoteBuild: Int,
        localVersion: String,
        localBuild: Int
    ) -> Bool {
        compare(remoteVersion, build: remoteBuild, to: localVersion, build: localBuild) == .orderedDescending
    }
}

// MARK: - Release API Response & Errors

private struct YGClientReleaseResponse: Decodable {
    let platform: String?
    let latestRelease: YGAppReleasePayload?
}

private struct YGClientReleaseListResponse: Decodable {
    let platform: String?
    let latestRelease: YGAppReleasePayload?
    let releases: [YGAppReleasePayload]?
}

enum YGAppUpdateError: LocalizedError {
    case invalidDownloadURL
    case missingChecksum
    case downloadFailed(String)
    case checksumMismatch(expected: String, actual: String)
    case mountFailed(String)
    case appBundleNotFound
    case bundleIdentifierMismatch(expected: String, actual: String)
    case codeSignatureInvalid(String)
    case destinationNotWritable(String)
    case installerLaunchFailed(String)

    var errorDescription: String? {
        switch self {
        case .invalidDownloadURL:
            return "更新包下载地址无效（仅允许 HTTPS 链接）。"
        case .missingChecksum:
            return "该版本缺少 SHA-256 校验值，无法自动安装，请点击「浏览器下载」手动安装。"
        case .downloadFailed(let detail):
            return "下载更新包失败：\(detail)"
        case .checksumMismatch:
            return "安装包 SHA-256 校验未通过，已中止安装以保护系统安全。"
        case .mountFailed(let detail):
            return "无法挂载更新镜像：\(detail)"
        case .appBundleNotFound:
            return "更新镜像中未找到意构加速应用程序包。"
        case .bundleIdentifierMismatch:
            return "安装包签名标识与当前应用不匹配，已中止安装。"
        case .codeSignatureInvalid(let detail):
            return detail.isEmpty
                ? "安装包代码签名校验未通过，已中止安装以保护系统安全。"
                : "安装包代码签名校验未通过，已中止安装：\(detail)"
        case .destinationNotWritable(let dir):
            return "没有写入 \(dir) 的权限，请点击「浏览器下载」手动拖入应用程序目录。"
        case .installerLaunchFailed(let detail):
            return "启动自动更新脚本失败：\(detail)"
        }
    }
}

// MARK: - Streaming DMG Downloader with Progress

final class YGDMGDownloadDelegate: NSObject, URLSessionDownloadDelegate, @unchecked Sendable {
    private let onProgress: (Int64, Int64) -> Void
    private var continuation: CheckedContinuation<URL, Error>?
    private var pendingResult: Result<URL, Error>?
    private let destinationURL: URL
    private var finished = false
    private let lock = NSLock()
    // Only touched from the session's serial delegate queue.
    private var lastProgressReportNanos: UInt64 = 0
    private static let progressReportIntervalNanos: UInt64 = 100_000_000

    init(destinationURL: URL, onProgress: @escaping (Int64, Int64) -> Void) {
        self.destinationURL = destinationURL
        self.onProgress = onProgress
    }

    /// Registers the continuation atomically. Returns `false` if already finished/cancelled
    /// (in which case the continuation is immediately resumed with the stored result).
    @discardableResult
    func setContinuation(_ continuation: CheckedContinuation<URL, Error>) -> Bool {
        lock.lock()
        if finished {
            let result = pendingResult ?? .failure(CancellationError())
            pendingResult = nil
            lock.unlock()
            continuation.resume(with: result)
            return false
        }
        self.continuation = continuation
        lock.unlock()
        return true
    }

    func cancel() {
        complete(.failure(CancellationError()))
    }

    private func complete(_ result: Result<URL, Error>) {
        lock.lock()
        guard !finished else {
            lock.unlock()
            return
        }
        finished = true
        let cont = continuation
        continuation = nil
        if cont == nil {
            pendingResult = result
        }
        lock.unlock()
        cont?.resume(with: result)
    }

    func urlSession(_ session: URLSession, didBecomeInvalidWithError error: Error?) {
        complete(.failure(error ?? CancellationError()))
    }

    func urlSession(
        _ session: URLSession,
        downloadTask: URLSessionDownloadTask,
        didWriteData bytesWritten: Int64,
        totalBytesWritten: Int64,
        totalBytesExpectedToWrite: Int64
    ) {
        // Throttle to 10 Hz so multi-MB/s downloads don't flood the main actor with SwiftUI updates.
        let now = DispatchTime.now().uptimeNanoseconds
        let isComplete = totalBytesExpectedToWrite > 0 && totalBytesWritten >= totalBytesExpectedToWrite
        guard isComplete || now &- lastProgressReportNanos >= Self.progressReportIntervalNanos else { return }
        lastProgressReportNanos = now
        onProgress(totalBytesWritten, totalBytesExpectedToWrite)
    }

    func urlSession(
        _ session: URLSession,
        downloadTask: URLSessionDownloadTask,
        didFinishDownloadingTo location: URL
    ) {
        if let http = downloadTask.response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            complete(.failure(YGAppUpdateError.downloadFailed("HTTP \(http.statusCode)")))
            return
        }
        do {
            let fm = FileManager.default
            if fm.fileExists(atPath: destinationURL.path) {
                try fm.removeItem(at: destinationURL)
            }
            try fm.moveItem(at: location, to: destinationURL)
            complete(.success(destinationURL))
        } catch {
            complete(.failure(YGAppUpdateError.downloadFailed(error.localizedDescription)))
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error {
            complete(.failure(error))
        }
    }
}

// MARK: - App Updater Coordinator

@MainActor
final class YGAppUpdater: ObservableObject {
    static let shared = YGAppUpdater()

    enum Phase: Equatable {
        case idle
        case available(YGAppReleasePayload)
        case downloading(release: YGAppReleasePayload, progress: Double, receivedBytes: Int64, totalBytes: Int64)
        case verifying(YGAppReleasePayload)
        case installing(YGAppReleasePayload)
        case failed(release: YGAppReleasePayload, message: String)
    }

    @Published private(set) var phase: Phase = .idle
    @Published private(set) var isChecking = false
    @Published private(set) var lastCheckedAt: Date?
    @Published private(set) var releaseHistory: [YGAppReleasePayload] = []
    @Published private(set) var isLoadingHistory = false
    @Published private(set) var historyError: String?
    @Published private(set) var lastHistoryFetchedAt: Date?

    var onRequestTerminate: (() -> Void)?

    private var periodicTask: Task<Void, Never>?
    private var activeInstallTask: Task<Void, Never>?
    private var activeDownloadDelegate: YGDMGDownloadDelegate?
    private var activeDownloadSession: URLSession?
    private var downloadGeneration: UInt64 = 0
    private var serverURLProvider: (() -> String)?

    private static let checkIntervalSeconds: UInt64 = 4 * 60 * 60

    var currentVersion: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "1.0.0"
    }

    var currentBuild: Int {
        if let raw = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String,
           let parsed = Int(raw.trimmingCharacters(in: .whitespacesAndNewlines)),
           parsed > 0 {
            return parsed
        }
        return 1
    }

    var activeRelease: YGAppReleasePayload? {
        switch phase {
        case .idle:
            return nil
        case .available(let r),
             .downloading(let r, _, _, _),
             .verifying(let r),
             .installing(let r),
             .failed(let r, _):
            return r
        }
    }

    var shouldShowSidebarBadge: Bool {
        activeRelease != nil
    }

    var isBusy: Bool {
        switch phase {
        case .downloading, .verifying, .installing:
            return true
        case .idle, .available, .failed:
            return false
        }
    }

    func startPeriodicChecks(serverURLProvider: @escaping () -> String) {
        self.serverURLProvider = serverURLProvider
        periodicTask?.cancel()
        periodicTask = Task { [weak self] in
            // Short delay so initial launch & proxy setup stay responsive.
            try? await Task.sleep(nanoseconds: 2_500_000_000)
            while !Task.isCancelled {
                guard let self else { return }
                let url = self.serverURLProvider?() ?? YGAuthClient.savedServerURL
                await self.checkForUpdates(serverURL: url, userInitiated: false)
                try? await Task.sleep(nanoseconds: Self.checkIntervalSeconds * 1_000_000_000)
            }
        }
    }

    func stopPeriodicChecks() {
        periodicTask?.cancel()
        periodicTask = nil
    }

    func applyServerRelease(_ release: YGAppReleasePayload?) {
        // Never interrupt an active download/verification/install flow.
        if isBusy { return }

        guard let release else {
            phase = .idle
            return
        }

        let newer = YGAppVersionComparator.isNewer(
            remoteVersion: release.version,
            remoteBuild: release.build,
            localVersion: currentVersion,
            localBuild: currentBuild
        )

        if newer {
            if case let .failed(prev, _) = phase, prev.id == release.id {
                return
            }
            phase = .available(release)
        } else {
            phase = .idle
        }
    }

    func isInstalledVersion(_ release: YGAppReleasePayload) -> Bool {
        guard YGAppVersionComparator.ParsedVersion(release.version)
            == YGAppVersionComparator.ParsedVersion(currentVersion) else {
            return false
        }
        if release.build > 0 {
            return release.build == currentBuild
        }
        return true
    }

    func isNewerThanInstalled(_ release: YGAppReleasePayload) -> Bool {
        YGAppVersionComparator.isNewer(
            remoteVersion: release.version,
            remoteBuild: release.build,
            localVersion: currentVersion,
            localBuild: currentBuild
        )
    }

    func fetchReleaseHistory(serverURL: String) async {
        guard !isLoadingHistory else { return }
        isLoadingHistory = true
        defer {
            isLoadingHistory = false
            lastCheckedAt = Date()
        }

        guard let normalized = try? YGAuthClient.normalizeServerURL(serverURL) else {
            historyError = "控制面服务器地址无效，无法拉取版本日志。"
            return
        }

        do {
            let (data, http) = try await YGAuthClient.sendControlPlaneData(
                baseURL: normalized,
                path: "/api/v1/client/releases?platform=macos&limit=30",
                method: "GET",
                cachePolicy: .reloadIgnoringLocalCacheData
            )

            if (200...299).contains(http.statusCode) {
                let decoded = try JSONDecoder().decode(YGClientReleaseListResponse.self, from: data)
                releaseHistory = decoded.releases ?? (decoded.latestRelease.map { [$0] } ?? [])
                historyError = nil
                lastHistoryFetchedAt = Date()
                applyServerRelease(decoded.latestRelease)
                return
            }

            // Backward-compatible fallback for older control planes that only expose /api/v1/client/release.
            if http.statusCode == 404 {
                let (fbData, fbHTTP) = try await YGAuthClient.sendControlPlaneData(
                    baseURL: normalized,
                    path: "/api/v1/client/release?platform=macos",
                    method: "GET",
                    cachePolicy: .reloadIgnoringLocalCacheData
                )
                if (200...299).contains(fbHTTP.statusCode) {
                    let decoded = try JSONDecoder().decode(YGClientReleaseResponse.self, from: fbData)
                    releaseHistory = decoded.latestRelease.map { [$0] } ?? []
                    historyError = nil
                    lastHistoryFetchedAt = Date()
                    applyServerRelease(decoded.latestRelease)
                    return
                }
            }

            historyError = "拉取版本日志失败（HTTP \(http.statusCode)）。"
        } catch is CancellationError {
            return
        } catch {
            historyError = "拉取版本日志失败：\(error.localizedDescription)"
        }
    }

    func checkForUpdates(serverURL: String, userInitiated: Bool) async {
        guard !isChecking else { return }
        isChecking = true
        defer {
            isChecking = false
            lastCheckedAt = Date()
        }

        guard let normalized = try? YGAuthClient.normalizeServerURL(serverURL) else {
            return
        }

        do {
            let (data, http) = try await YGAuthClient.sendControlPlaneData(
                baseURL: normalized,
                path: "/api/v1/client/release?platform=macos",
                method: "GET",
                cachePolicy: .reloadIgnoringLocalCacheData
            )
            guard (200...299).contains(http.statusCode) else {
                return
            }
            let decoded = try JSONDecoder().decode(YGClientReleaseResponse.self, from: data)
            applyServerRelease(decoded.latestRelease)
        } catch {
            // Silent on background checks; keep existing state intact.
            _ = userInitiated
        }
    }

    func startInstall() {
        guard let release = activeRelease, !isBusy else { return }
        downloadGeneration &+= 1
        let generation = downloadGeneration
        activeInstallTask?.cancel()
        activeInstallTask = Task { [weak self] in
            await self?.runDownloadVerifyAndInstall(release, generation: generation)
        }
    }

    func cancelDownload() {
        downloadGeneration &+= 1
        activeInstallTask?.cancel()
        activeInstallTask = nil
        activeDownloadDelegate?.cancel()
        activeDownloadDelegate = nil
        activeDownloadSession?.invalidateAndCancel()
        activeDownloadSession = nil
        if let release = activeRelease {
            phase = .available(release)
        }
    }

    func openDownloadPage(_ release: YGAppReleasePayload) {
        guard let url = URL(string: release.downloadUrl),
              url.scheme?.lowercased() == "https" else {
            return
        }
        NSWorkspace.shared.open(url)
    }

    // MARK: - Download -> SHA-256 -> Mount & Pre-flight -> Detached Replace & Relaunch

    private func runDownloadVerifyAndInstall(_ release: YGAppReleasePayload, generation: UInt64) async {
        guard generation == downloadGeneration else { return }
        guard let downloadURL = URL(string: release.downloadUrl),
              downloadURL.scheme?.lowercased() == "https" else {
            phase = .failed(release: release, message: YGAppUpdateError.invalidDownloadURL.localizedDescription)
            return
        }
        let expectedSha = release.sha256.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !expectedSha.isEmpty else {
            phase = .failed(release: release, message: YGAppUpdateError.missingChecksum.localizedDescription)
            return
        }

        let stagingDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("yg-vpn-update-\(UUID().uuidString)", isDirectory: true)
        let dmgURL = stagingDir.appendingPathComponent("YG-VPN-\(release.version).dmg")
        var attachedMountPoint: String?

        func cleanupOnFailure() async {
            if let mp = attachedMountPoint {
                attachedMountPoint = nil
                await Self.detachDMG(at: mp)
            }
            await Task.detached(priority: .utility) {
                try? FileManager.default.removeItem(at: stagingDir)
            }.value
        }

        do {
            try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
            guard generation == downloadGeneration else { throw CancellationError() }
            phase = .downloading(release: release, progress: 0, receivedBytes: 0, totalBytes: -1)

            try await downloadDMG(from: downloadURL, to: dmgURL, release: release, generation: generation)
            try Task.checkCancellation()
            guard generation == downloadGeneration else { throw CancellationError() }

            phase = .verifying(release)
            let actualSha = try await Task.detached(priority: .userInitiated) {
                try Self.computeFileSHA256(url: dmgURL)
            }.value
            guard actualSha == expectedSha else {
                throw YGAppUpdateError.checksumMismatch(expected: expectedSha, actual: actualSha)
            }
            try Task.checkCancellation()
            guard generation == downloadGeneration else { throw CancellationError() }

            phase = .installing(release)
            let targetAppPath = Self.resolveTargetAppPath()
            let targetParentDir = (targetAppPath as NSString).deletingLastPathComponent
            guard FileManager.default.isWritableFile(atPath: targetParentDir) else {
                throw YGAppUpdateError.destinationNotWritable(targetParentDir)
            }

            let expectedBundleID = Bundle.main.bundleIdentifier ?? "com.winjay.personalvpn"
            let prepared = try await Task.detached(priority: .userInitiated) {
                try await Self.mountAndValidateDMG(dmgURL: dmgURL, expectedBundleID: expectedBundleID)
            }.value
            attachedMountPoint = prepared.mountPoint
            try Task.checkCancellation()
            guard generation == downloadGeneration else { throw CancellationError() }

            try Self.launchDetachedInstallerScript(
                stagingDir: stagingDir,
                mountPoint: prepared.mountPoint,
                sourceAppPath: prepared.sourceAppPath,
                targetAppPath: targetAppPath,
                currentPID: ProcessInfo.processInfo.processIdentifier
            )

            // Ownership of stagingDir & mountPoint is now transferred to the detached installer.
            attachedMountPoint = nil
            if let onRequestTerminate {
                onRequestTerminate()
            } else {
                for window in NSApp.windows {
                    if let sheet = window.attachedSheet {
                        window.endSheet(sheet)
                    }
                    window.orderOut(nil)
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) {
                    NSApp.terminate(nil)
                }
            }

            // UI failsafe: never stay stuck forever on `.installing` without buttons if termination
            // were somehow blocked by an external modal panel.
            Task { @MainActor [weak self] in
                try? await Task.sleep(nanoseconds: 10_000_000_000)
                guard let self, self.downloadGeneration == generation else { return }
                if case .installing(let current) = self.phase, current.id == release.id {
                    self.phase = .failed(
                        release: release,
                        message: "应用未能自动退出，请手动退出意构加速后重试，或点击「浏览器下载」手动安装。"
                    )
                }
            }
        } catch is CancellationError {
            if generation == downloadGeneration {
                phase = .available(release)
            }
            await cleanupOnFailure()
        } catch {
            if generation == downloadGeneration {
                let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                phase = .failed(release: release, message: message)
            }
            await cleanupOnFailure()
        }
    }

    private func downloadDMG(from remoteURL: URL, to localURL: URL, release: YGAppReleasePayload, generation: UInt64) async throws {
        let attempts = YGAuthClient.downloadAttempts(for: remoteURL)
        var lastError: Error?
        var skipRemainingSystemProxy = false
        var attemptCount = 0

        for attempt in attempts {
            try Task.checkCancellation()
            guard generation == downloadGeneration else { throw CancellationError() }
            if attempt.transport == .systemProxy && skipRemainingSystemProxy {
                continue
            }
            if attemptCount > 0 {
                try? FileManager.default.removeItem(at: localURL)
                if case .downloading = phase {
                    phase = .downloading(release: release, progress: 0, receivedBytes: 0, totalBytes: -1)
                }
            }
            attemptCount += 1

            let config: URLSessionConfiguration
            switch attempt.transport {
            case .direct:
                config = YGAuthClient.makeDirectSessionConfiguration(requestTimeout: 15, resourceTimeout: 600)
            case .systemProxy:
                config = YGAuthClient.makeSystemProxySessionConfiguration(requestTimeout: 20, resourceTimeout: 600)
            }

            do {
                try await downloadDMGAttempt(
                    from: attempt.url,
                    to: localURL,
                    release: release,
                    generation: generation,
                    configuration: config
                )
                return
            } catch is CancellationError {
                throw CancellationError()
            } catch let urlError as URLError {
                if urlError.code == .cancelled || Task.isCancelled || generation != downloadGeneration {
                    throw CancellationError()
                }
                lastError = urlError
                if attempt.transport == .systemProxy {
                    skipRemainingSystemProxy = true
                }
                if YGAuthClient.shouldFallback(for: urlError) {
                    continue
                }
                throw urlError
            } catch {
                // HTTP 4xx/5xx or filesystem errors indicate transport succeeded or local failure; do not fallback.
                throw error
            }
        }

        throw lastError ?? YGAppUpdateError.downloadFailed("无法连接更新包服务器")
    }

    private func downloadDMGAttempt(
        from remoteURL: URL,
        to localURL: URL,
        release: YGAppReleasePayload,
        generation: UInt64,
        configuration: URLSessionConfiguration
    ) async throws {
        guard generation == downloadGeneration else { throw CancellationError() }
        let delegate = YGDMGDownloadDelegate(destinationURL: localURL) { [weak self] received, total in
            let progress: Double = total > 0 ? min(1, max(0, Double(received) / Double(total))) : 0
            Task { @MainActor [weak self] in
                guard let self, self.downloadGeneration == generation else { return }
                if case .downloading = self.phase {
                    self.phase = .downloading(
                        release: release,
                        progress: progress,
                        receivedBytes: received,
                        totalBytes: total
                    )
                }
            }
        }
        let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
        activeDownloadDelegate = delegate
        activeDownloadSession = session
        defer {
            delegate.cancel()
            session.finishTasksAndInvalidate()
            if activeDownloadDelegate === delegate {
                activeDownloadDelegate = nil
            }
            if activeDownloadSession === session {
                activeDownloadSession = nil
            }
        }

        _ = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<URL, Error>) in
                guard delegate.setContinuation(cont) else {
                    return
                }
                let task = session.downloadTask(with: remoteURL)
                task.resume()
            }
        } onCancel: {
            delegate.cancel()
            session.invalidateAndCancel()
        }
    }

    // MARK: - Static Helpers (Safe for Unit Testing & Background Execution)

    nonisolated static func computeFileSHA256(url: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let chunk = try handle.read(upToCount: 256 * 1024) ?? Data()
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        let digest = hasher.finalize()
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    nonisolated static func resolveTargetAppPath() -> String {
        let bundlePath = Bundle.main.bundlePath
        if bundlePath.hasPrefix("/Applications/") && bundlePath.hasSuffix(".app") {
            return bundlePath
        }
        return "/Applications/YG VPN.app"
    }

    nonisolated private static func runProcessCapturingOutput(
        executablePath: String,
        arguments: [String]
    ) throws -> (status: Int32, stdout: Data, stderr: Data) {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executablePath)
        proc.arguments = arguments
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        try proc.run()
        try? outPipe.fileHandleForWriting.close()
        try? errPipe.fileHandleForWriting.close()
        defer {
            try? outPipe.fileHandleForReading.close()
            try? errPipe.fileHandleForReading.close()
        }

        // Drain stdout and stderr concurrently before waiting for exit to prevent 64KB pipe deadlocks.
        final class OutputBox: @unchecked Sendable {
            var stdout = Data()
            var stderr = Data()
        }
        let box = OutputBox()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            box.stdout = outPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.enter()
        DispatchQueue.global(qos: .userInitiated).async {
            box.stderr = errPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }
        group.wait()
        proc.waitUntilExit()
        return (proc.terminationStatus, box.stdout, box.stderr)
    }

    nonisolated private static func mountAndValidateDMG(
        dmgURL: URL,
        expectedBundleID: String
    ) async throws -> (mountPoint: String, sourceAppPath: String) {
        let attachResult = try runProcessCapturingOutput(
            executablePath: "/usr/bin/hdiutil",
            arguments: ["attach", "-nobrowse", "-readonly", "-plist", dmgURL.path]
        )

        let outData = attachResult.stdout
        let errText = String(data: attachResult.stderr, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        guard attachResult.status == 0 else {
            throw YGAppUpdateError.mountFailed(errText.isEmpty ? "exit \(attachResult.status)" : errText)
        }

        guard let plist = try PropertyListSerialization.propertyList(from: outData, options: [], format: nil) as? [String: Any],
              let entities = plist["system-entities"] as? [[String: Any]],
              let mountPoint = entities.compactMap({ $0["mount-point"] as? String }).first(where: { !$0.isEmpty }) else {
            throw YGAppUpdateError.mountFailed("无法解析 DMG 挂载目录")
        }

        let fm = FileManager.default
        let preferredApp = (mountPoint as NSString).appendingPathComponent("YG VPN.app")
        let sourceAppPath: String
        if fm.fileExists(atPath: preferredApp) {
            sourceAppPath = preferredApp
        } else if let firstApp = (try? fm.contentsOfDirectory(atPath: mountPoint))?.first(where: { $0.hasSuffix(".app") }) {
            sourceAppPath = (mountPoint as NSString).appendingPathComponent(firstApp)
        } else {
            await detachDMG(at: mountPoint)
            throw YGAppUpdateError.appBundleNotFound
        }

        let infoPlistURL = URL(fileURLWithPath: sourceAppPath)
            .appendingPathComponent("Contents/Info.plist")
        guard let infoData = try? Data(contentsOf: infoPlistURL),
              let infoDict = try? PropertyListSerialization.propertyList(from: infoData, options: [], format: nil) as? [String: Any],
              let bundleID = infoDict["CFBundleIdentifier"] as? String else {
            await detachDMG(at: mountPoint)
            throw YGAppUpdateError.appBundleNotFound
        }

        if !expectedBundleID.isEmpty && bundleID != expectedBundleID {
            await detachDMG(at: mountPoint)
            throw YGAppUpdateError.bundleIdentifierMismatch(expected: expectedBundleID, actual: bundleID)
        }

        let signResult: (status: Int32, stdout: Data, stderr: Data)
        do {
            signResult = try runProcessCapturingOutput(
                executablePath: "/usr/bin/codesign",
                arguments: ["--verify", "--deep", "--strict", sourceAppPath]
            )
        } catch {
            await detachDMG(at: mountPoint)
            throw YGAppUpdateError.codeSignatureInvalid(error.localizedDescription)
        }
        guard signResult.status == 0 else {
            let signErr = String(data: signResult.stderr, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            await detachDMG(at: mountPoint)
            throw YGAppUpdateError.codeSignatureInvalid(signErr.isEmpty ? "exit \(signResult.status)" : signErr)
        }

        return (mountPoint, sourceAppPath)
    }

    nonisolated private static func detachDMG(at mountPoint: String) async {
        await Task.detached(priority: .utility) {
            let runDetach: ([String]) -> Int32? = { arguments in
                let proc = Process()
                proc.executableURL = URL(fileURLWithPath: "/usr/bin/hdiutil")
                proc.arguments = arguments
                proc.standardOutput = FileHandle.nullDevice
                proc.standardError = FileHandle.nullDevice
                do {
                    try proc.run()
                    proc.waitUntilExit()
                    return proc.terminationStatus
                } catch {
                    return nil
                }
            }
            if let status = runDetach(["detach", mountPoint]), status != 0 {
                _ = runDetach(["detach", mountPoint, "-force"])
            }
        }.value
    }

    nonisolated private static func launchDetachedInstallerScript(
        stagingDir: URL,
        mountPoint: String,
        sourceAppPath: String,
        targetAppPath: String,
        currentPID: Int32
    ) throws {
        let scriptURL = stagingDir.appendingPathComponent("install-update.sh")
        let scriptBody = """
        #!/bin/bash
        set -euo pipefail

        OLD_PID="$1"
        MOUNT_POINT="$2"
        SOURCE_APP="$3"
        TARGET_APP="$4"
        STAGING_DIR="$5"

        PARENT_DIR="$(dirname "$TARGET_APP")"
        BACKUP_APP="${PARENT_DIR}/.YG-VPN-backup-$$.app"
        LOG_DIR="${HOME}/Library/Logs/YG VPN"
        LOG_FILE="${LOG_DIR}/updater.log"
        /bin/mkdir -p "$LOG_DIR" 2>/dev/null || true
        exec >>"$LOG_FILE" 2>&1 || true

        log() {
          printf '[%s] %s\n' "$(/bin/date '+%Y-%m-%d %H:%M:%S')" "$*"
        }

        cleanup() {
          /usr/bin/hdiutil detach "$MOUNT_POINT" -force >/dev/null 2>&1 || true
          /bin/rm -rf "$STAGING_DIR" >/dev/null 2>&1 || true
        }
        trap cleanup EXIT

        log "Starting app update: old_pid=${OLD_PID} target=${TARGET_APP}"

        # Wait up to 30s for the current YG VPN process to quit cleanly and restore proxy state.
        waited=0
        while /bin/kill -0 "$OLD_PID" 2>/dev/null; do
          if [ "$waited" -ge 150 ]; then
            log "Timed out waiting for old PID ${OLD_PID} to exit; aborting update."
            exit 1
          fi
          /bin/sleep 0.2
          waited=$((waited + 1))
        done

        # Atomic swap with rollback protection; never touches Clash Party or other apps.
        had_backup=0
        if [ -d "$TARGET_APP" ]; then
          /bin/rm -rf "$BACKUP_APP" 2>/dev/null || true
          /bin/mv "$TARGET_APP" "$BACKUP_APP"
          had_backup=1
        fi

        if /usr/bin/ditto "$SOURCE_APP" "$TARGET_APP"; then
          /usr/bin/xattr -dr com.apple.quarantine "$TARGET_APP" >/dev/null 2>&1 || true
          if [ "$had_backup" -eq 1 ]; then
            /bin/rm -rf "$BACKUP_APP" 2>/dev/null || true
          fi
          log "Replaced ${TARGET_APP} successfully; relaunching."
          /usr/bin/open "$TARGET_APP"
        else
          log "ditto failed; rolling back to backup."
          /bin/rm -rf "$TARGET_APP" 2>/dev/null || true
          if [ "$had_backup" -eq 1 ] && [ -d "$BACKUP_APP" ]; then
            /bin/mv "$BACKUP_APP" "$TARGET_APP"
            /usr/bin/open "$TARGET_APP"
          fi
          exit 1
        fi
        """

        try scriptBody.write(to: scriptURL, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: scriptURL.path)

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/nohup")
        proc.arguments = [
            "/bin/bash",
            scriptURL.path,
            String(currentPID),
            mountPoint,
            sourceAppPath,
            targetAppPath,
            stagingDir.path,
        ]
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
        } catch {
            throw YGAppUpdateError.installerLaunchFailed(error.localizedDescription)
        }
    }
}

// MARK: - App Update Sheet UI

struct YGAppUpdateSheet: View {
    @ObservedObject var updater: YGAppUpdater
    let onDismiss: () -> Void
    @Environment(\.ygTheme) private var ygTheme

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let release = updater.activeRelease {
                headerSection(release)
                notesSection(release)
                statusSection
                footerSection(release)
            } else {
                VStack(alignment: .leading, spacing: 10) {
                    Text("当前已是最新版本")
                        .font(.yg(15, weight: .semibold))
                    Text("意构加速 v\(updater.currentVersion) (Build \(updater.currentBuild))")
                        .font(.yg(12))
                        .foregroundStyle(.secondary)
                    HStack {
                        Spacer()
                        Button("关闭", action: onDismiss)
                            .buttonStyle(.borderedProminent)
                            .tint(ygTheme.accent)
                            .controlSize(.regular)
                    }
                }
            }
        }
        .padding(20)
        .font(.yg(12.5))
        .frame(width: 430)
        .background(YGGlassTokens.canvasBackground)
    }

    private func headerSection(_ release: YGAppReleasePayload) -> some View {
        HStack(alignment: .center, spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill((release.forceUpdate ? YGAuthPalette.amber : ygTheme.accent).opacity(0.14))
                    .frame(width: 40, height: 40)
                Image(systemName: "arrow.down.circle.fill")
                    .font(.system(size: 21, weight: .semibold))
                    .foregroundStyle(release.forceUpdate ? YGAuthPalette.amber : ygTheme.accent)
            }

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text("发现新版本 v\(release.version)")
                        .font(.yg(15, weight: .semibold))
                    if release.forceUpdate {
                        Text("重要更新")
                            .font(.yg(10, weight: .semibold))
                            .foregroundStyle(YGAuthPalette.amber)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(YGAuthPalette.amberSoft))
                    }
                }
                Text("当前 v\(updater.currentVersion) (Build \(updater.currentBuild)) → 新版 v\(release.version) (Build \(release.build))")
                    .font(.yg(11.5))
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
            Spacer(minLength: 0)
        }
    }

    private func notesSection(_ release: YGAppReleasePayload) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("更新内容")
                .font(.yg(11.5, weight: .semibold))
                .foregroundStyle(.secondary)
            ScrollView {
                Text(release.releaseNotes.isEmpty ? "本次版本包含体验优化与稳定性修复。" : release.releaseNotes)
                    .font(.yg(12.5))
                    .foregroundStyle(.primary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
            .frame(minHeight: 72, maxHeight: 150)
            .padding(10)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(YGGlassTokens.wellBackground)
                    .overlay(
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .strokeBorder(YGGlassTokens.hairline, lineWidth: 0.75)
                    )
            )

            HStack(spacing: 6) {
                Image(systemName: release.sha256.isEmpty ? "info.circle" : "checkmark.shield.fill")
                    .font(.system(size: 11))
                    .foregroundStyle(release.sha256.isEmpty ? Color.secondary : Color.green)
                Text(release.sha256.isEmpty
                     ? "下载完成后将自动覆盖安装至应用程序目录并重启。"
                     : "已启用 SHA-256 校验，校验通过后自动覆盖安装并重启。")
                    .font(.yg(11))
                    .foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var statusSection: some View {
        switch updater.phase {
        case let .downloading(_, progress, received, total):
            VStack(alignment: .leading, spacing: 5) {
                if total > 0 {
                    ProgressView(value: progress)
                        .progressViewStyle(.linear)
                        .tint(ygTheme.accent)
                } else {
                    ProgressView()
                        .progressViewStyle(.linear)
                        .tint(ygTheme.accent)
                }
                HStack {
                    Text("正在下载安装包…")
                        .font(.yg(11.5))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text(Self.formatDownloadProgress(received: received, total: total, progress: progress))
                        .font(.yg(11.5, weight: .medium))
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
            }
        case .verifying:
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("正在校验安装包完整性 (SHA-256)…")
                    .font(.yg(12))
                    .foregroundStyle(.secondary)
            }
        case .installing:
            HStack(spacing: 8) {
                ProgressView().controlSize(.small)
                Text("校验通过，正在安全退出并覆盖安装新版意构加速…")
                    .font(.yg(12))
                    .foregroundStyle(ygTheme.accentInk)
            }
        case let .failed(_, message):
            HStack(alignment: .top, spacing: 7) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 12))
                    .foregroundStyle(.red)
                    .padding(.top, 1)
                Text(message)
                    .font(.yg(11.5))
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(9)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(YGAuthPalette.redSoft)
            )
        case .idle, .available:
            EmptyView()
        }
    }

    private func footerSection(_ release: YGAppReleasePayload) -> some View {
        HStack(spacing: 8) {
            if case .failed = updater.phase {
                Button("浏览器下载") {
                    updater.openDownloadPage(release)
                }
                .controlSize(.regular)
            }

            Spacer(minLength: 0)

            switch updater.phase {
            case .downloading:
                Button("取消下载") {
                    updater.cancelDownload()
                }
                .controlSize(.regular)
            case .verifying, .installing:
                EmptyView()
            case .failed:
                Button("稍后再说", action: onDismiss)
                    .controlSize(.regular)
                Button("重试更新") {
                    updater.startInstall()
                }
                .buttonStyle(.borderedProminent)
                .tint(ygTheme.accent)
                .controlSize(.regular)
            case .available, .idle:
                Button("稍后再说", action: onDismiss)
                    .controlSize(.regular)
                Button("立即更新并重启") {
                    updater.startInstall()
                }
                .buttonStyle(.borderedProminent)
                .tint(ygTheme.accent)
                .controlSize(.regular)
            }
        }
        .padding(.top, 2)
    }

    private static let byteCountFormatter: ByteCountFormatter = {
        let fmt = ByteCountFormatter()
        fmt.countStyle = .file
        return fmt
    }()

    private static func formatDownloadProgress(received: Int64, total: Int64, progress: Double) -> String {
        let fmt = byteCountFormatter
        let r = fmt.string(fromByteCount: max(0, received))
        if total > 0 {
            let t = fmt.string(fromByteCount: total)
            return "\(r) / \(t) (\(Int((progress * 100).rounded()))%)"
        }
        return r
    }
}

// MARK: - Release Notes / Version Changelog View

struct YGReleaseNotesView: View {
    @ObservedObject var updater: YGAppUpdater
    let serverURL: String
    let onOpenUpdateSheet: () -> Void

    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private static let publishDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "zh_CN")
        f.timeZone = .autoupdatingCurrent
        f.dateFormat = "yyyy-MM-dd HH:mm"
        return f
    }()

    private static let syncTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "zh_CN")
        f.timeZone = .autoupdatingCurrent
        f.dateFormat = "HH:mm"
        return f
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            currentVersionBanner

            if let error = updater.historyError {
                HStack(spacing: 7) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.red)
                    Text(error)
                        .font(.yg(11.5))
                        .foregroundStyle(.red)
                        .lineLimit(2)
                    Spacer(minLength: 4)
                    Button("重试") {
                        Task { await updater.fetchReleaseHistory(serverURL: serverURL) }
                    }
                    .controlSize(.small)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(YGAuthPalette.redSoft)
                )
            }

            if updater.isLoadingHistory && updater.releaseHistory.isEmpty {
                VStack(spacing: 10) {
                    if !reduceMotion {
                        ProgressView().controlSize(.small)
                    }
                    Text("正在拉取版本日志…")
                        .font(.yg(12.5))
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(.vertical, 40)
            } else if updater.releaseHistory.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "clock.arrow.circlepath")
                        .font(.system(size: 24, weight: .medium))
                        .foregroundStyle(.tertiary)
                    Text("暂无版本日志")
                        .font(.yg(13.5, weight: .semibold))
                        .foregroundStyle(.secondary)
                    Text("管理后台在「版本推送」中发布新版本后，版本号与更新说明会同步展示在这里。")
                        .font(.yg(12))
                        .foregroundStyle(.tertiary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 340)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(.vertical, 36)
            } else {
                ScrollView(.vertical, showsIndicators: true) {
                    LazyVStack(alignment: .leading, spacing: 10) {
                        ForEach(updater.releaseHistory) { release in
                            releaseCard(release)
                        }
                    }
                    .padding(.bottom, 8)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .onAppear {
            let needsInitialLoad = updater.releaseHistory.isEmpty
            let isStale = updater.lastHistoryFetchedAt.map { Date().timeIntervalSince($0) > 30 } ?? true
            if needsInitialLoad || isStale {
                Task { await updater.fetchReleaseHistory(serverURL: serverURL) }
            }
        }
    }

    private var currentVersionBanner: some View {
        HStack(spacing: 10) {
            ZStack {
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill((updater.activeRelease != nil ? ygTheme.accent : YGPalette.connected).opacity(0.13))
                    .frame(width: 32, height: 32)
                Image(systemName: updater.activeRelease != nil ? "arrow.down.circle.fill" : "checkmark.seal.fill")
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(updater.activeRelease != nil ? ygTheme.accent : YGPalette.connected)
            }

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text("当前版本 v\(updater.currentVersion)")
                        .font(.yg(13, weight: .semibold))
                        .monospacedDigit()
                    Text("Build \(updater.currentBuild)")
                        .font(.ygMono(10.5, weight: .medium))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(Capsule().fill(YGGlassTokens.wellBackground))
                }
                if let latest = updater.activeRelease {
                    Text("检测到新版本 v\(latest.version) (Build \(latest.build))，可立即升级")
                        .font(.yg(11.5))
                        .foregroundStyle(ygTheme.accentInk)
                } else if let fetchedAt = updater.lastHistoryFetchedAt {
                    Text("已是最新版本 · 同步于 \(Self.syncTimeFormatter.string(from: fetchedAt))")
                        .font(.yg(11.5))
                        .foregroundStyle(.secondary)
                } else {
                    Text("与管理后台「版本推送」记录保持同步")
                        .font(.yg(11.5))
                        .foregroundStyle(.tertiary)
                }
            }

            Spacer(minLength: 8)

            if updater.activeRelease != nil {
                Button(updateActionTitle) {
                    onOpenUpdateSheet()
                }
                .buttonStyle(YGProminentButtonStyle(compact: true))
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .modifier(YGCard(radius: 12))
    }

    private var updateActionTitle: String {
        switch updater.phase {
        case .downloading(_, let progress, _, let total):
            return total > 0 ? "下载中 \(Int((progress * 100).rounded()))%" : "下载中…"
        case .verifying:
            return "校验中…"
        case .installing:
            return "安装中…"
        case .failed:
            return "重试更新"
        case .available, .idle:
            return "立即更新"
        }
    }

    private func releaseCard(_ release: YGAppReleasePayload) -> some View {
        let isCurrent = updater.isInstalledVersion(release)
        let isNewerActive = release.isActive && updater.isNewerThanInstalled(release)

        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 6) {
                Text("v\(release.version)")
                    .font(.yg(14, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(isNewerActive ? ygTheme.accentInk : Color.primary)

                Text("Build \(release.build)")
                    .font(.ygMono(10.5, weight: .medium))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1.5)
                    .background(Capsule().fill(YGGlassTokens.wellBackground))

                if isCurrent {
                    badgePill("当前版本", fg: YGPalette.connected, bg: YGAuthPalette.greenSoft)
                }

                if release.isActive {
                    badgePill("最新推送", fg: ygTheme.accentInk, bg: ygTheme.accent.opacity(0.13))
                }

                if release.forceUpdate {
                    badgePill("重要更新", fg: YGAuthPalette.amber, bg: YGAuthPalette.amberSoft)
                }

                Spacer(minLength: 6)

                if let formattedDate = Self.formatPublishDate(release.publishedAt) {
                    Text(formattedDate)
                        .font(.yg(11))
                        .monospacedDigit()
                        .foregroundStyle(.tertiary)
                }
            }

            Rectangle()
                .fill(YGGlassTokens.hairline)
                .frame(height: 1)

            releaseNotesBody(release.releaseNotes)

            if isNewerActive {
                HStack {
                    Spacer(minLength: 0)
                    Button("更新至 v\(release.version)") {
                        updater.applyServerRelease(release)
                        onOpenUpdateSheet()
                    }
                    .controlSize(.small)
                }
                .padding(.top, 2)
            }
        }
        .padding(.horizontal, 13)
        .padding(.vertical, 11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .modifier(YGCard(radius: 12, selected: isNewerActive))
    }

    private func badgePill(_ text: String, fg: Color, bg: Color) -> some View {
        Text(text)
            .font(.yg(10, weight: .semibold))
            .foregroundStyle(fg)
            .padding(.horizontal, 6)
            .padding(.vertical, 1.5)
            .background(Capsule().fill(bg))
            .fixedSize()
    }

    @ViewBuilder
    private func releaseNotesBody(_ raw: String) -> some View {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            Text("暂无更新说明")
                .font(.yg(12))
                .foregroundStyle(.tertiary)
        } else {
            let lines = trimmed
                .replacingOccurrences(of: "\r\n", with: "\n")
                .components(separatedBy: "\n")
            VStack(alignment: .leading, spacing: 4) {
                ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                    let clean = line.trimmingCharacters(in: .whitespaces)
                    if clean.isEmpty {
                        Spacer().frame(height: 3)
                    } else if let heading = Self.stripHeadingPrefix(clean) {
                        Text(heading)
                            .font(.yg(12.5, weight: .semibold))
                            .foregroundStyle(.primary)
                            .padding(.top, 2)
                            .textSelection(.enabled)
                    } else if let bullet = Self.stripBulletPrefix(clean) {
                        HStack(alignment: .top, spacing: 7) {
                            Circle()
                                .fill(ygTheme.accent.opacity(0.75))
                                .frame(width: 4.5, height: 4.5)
                                .padding(.top, 6)
                            Text(bullet)
                                .font(.yg(12.5))
                                .foregroundStyle(.primary)
                                .fixedSize(horizontal: false, vertical: true)
                                .textSelection(.enabled)
                        }
                    } else {
                        Text(clean)
                            .font(.yg(12.5))
                            .foregroundStyle(.primary)
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private static func stripHeadingPrefix(_ line: String) -> String? {
        for prefix in ["### ", "## ", "# "] {
            if line.hasPrefix(prefix) {
                let text = String(line.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
                return text.isEmpty ? nil : text
            }
        }
        return nil
    }

    private static func stripBulletPrefix(_ line: String) -> String? {
        for prefix in ["- ", "* ", "• "] {
            if line.hasPrefix(prefix) {
                let text = String(line.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
                return text.isEmpty ? nil : text
            }
        }
        return nil
    }

    private static func formatPublishDate(_ raw: String?) -> String? {
        guard let raw, let date = YGAuthClient.parseISO8601(raw) else { return nil }
        return publishDateFormatter.string(from: date)
    }
}

import Foundation

/// Structured runtime snapshot used to render a sanitized plain-text diagnostics summary.
struct YGDiagnosticsInput: Sendable {
    let appVersion: String
    let osVersion: String
    let phaseDescription: String
    let nodeDisplayName: String?
    let regionCode: String?
    let mode: String
    let ruleSource: String
    let ruleCount: Int
    let mixedPort: Int?
    let httpPort: Int?
    let socksPort: Int?
    let systemProxyEnabled: Bool
    let tunEnabled: Bool
    let helperInstalled: Bool
    let exitIP: String?
    let latencyMS: Int?
    let handshakeTime: Date?
    let geoDataFiles: [YGGeoDataFileStatus]
    let lastError: String?

    init(
        appVersion: String,
        osVersion: String,
        phaseDescription: String,
        nodeDisplayName: String?,
        regionCode: String?,
        mode: String,
        ruleSource: String,
        ruleCount: Int,
        mixedPort: Int?,
        httpPort: Int?,
        socksPort: Int?,
        systemProxyEnabled: Bool,
        tunEnabled: Bool,
        helperInstalled: Bool,
        exitIP: String?,
        latencyMS: Int?,
        handshakeTime: Date?,
        geoDataFiles: [YGGeoDataFileStatus],
        lastError: String?
    ) {
        self.appVersion = appVersion
        self.osVersion = osVersion
        self.phaseDescription = phaseDescription
        self.nodeDisplayName = nodeDisplayName
        self.regionCode = regionCode
        self.mode = mode
        self.ruleSource = ruleSource
        self.ruleCount = ruleCount
        self.mixedPort = mixedPort
        self.httpPort = httpPort
        self.socksPort = socksPort
        self.systemProxyEnabled = systemProxyEnabled
        self.tunEnabled = tunEnabled
        self.helperInstalled = helperInstalled
        self.exitIP = exitIP
        self.latencyMS = latencyMS
        self.handshakeTime = handshakeTime
        self.geoDataFiles = geoDataFiles
        self.lastError = lastError
    }
}

/// Generates strictly sanitized plain-text diagnostics summaries safe to copy and share for troubleshooting.
enum YGDiagnosticsReport {
    private struct SanitizeRule {
        let regex: NSRegularExpression
        let template: String
    }

    private static let sanitizeRules: [SanitizeRule] = [
        // 1. PEM private key blocks.
        makeRule(
            pattern: #"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"#,
            template: "[已脱敏私钥]"
        ),
        // 2. Quoted sensitive key-value pairs (JSON / YAML / INI / logs), preserving key name and quotes.
        makeRule(
            pattern: #"(?i)(["']?\b[a-z0-9_-]*(?:password|passwd|private[-_]?key|pre[-_]?shared[-_]?key|preshared[-_]?key|secret|token|uuid)\b["']?\s*[:=]\s*)(["'])[^"'\r\n]*\2"#,
            template: "$1$2[已脱敏]$2"
        ),
        // 3. Bearer authorization tokens.
        makeRule(
            pattern: #"(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]{8,}"#,
            template: "$1[已脱敏]"
        ),
        // 4. Unquoted sensitive key-value pairs (YAML / INI / URL query / logs); idempotent on [已脱敏].
        makeRule(
            pattern: #"(?i)(\b[a-z0-9_-]*(?:password|passwd|private[-_]?key|pre[-_]?shared[-_]?key|preshared[-_]?key|secret|token|uuid)\b\s*[:=]\s*)(?!\[已脱敏\](?:[\s,;'"&}\]\r\n]|$))([^\s,;'"&}\]\r\n]+)"#,
            template: "$1[已脱敏]"
        ),
        // 5. Embedded credentials in URLs (scheme://user:pass@host).
        makeRule(
            pattern: #"(://)([^/\s:@]+:[^/\s@]+)(@)"#,
            template: "$1[已脱敏]$3"
        ),
        // 6. Standard UUIDs (v1-v5 / generic 8-4-4-4-12 hex format).
        makeRule(
            pattern: #"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"#,
            template: "[已脱敏]"
        ),
        // 7. WireGuard 44-char (and 43-char) Base64 keys ([A-Za-z0-9+/]{42,43}= or ==).
        //    Do not exclude '=' in the lookbehind so `key=<wg-key>` is also redacted.
        makeRule(
            pattern: #"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{42,43}={1,2}(?![A-Za-z0-9+/=])"#,
            template: "[已脱敏]"
        ),
        // 8. macOS user home path segments (/Users/<username>/ or trailing /Users/<username>).
        makeRule(
            pattern: #"(?i)(/Users/)([^/\s'"`:,;)\]}\r\n]+)"#,
            template: "$1<user>"
        )
    ]

    /// Redacts WireGuard Base64 keys, UUIDs, sensitive key-value credentials, and macOS usernames from arbitrary text.
    static func sanitize(_ text: String) -> String {
        guard !text.isEmpty else { return text }
        var result = text
        for rule in sanitizeRules {
            let range = NSRange(result.startIndex..<result.endIndex, in: result)
            result = rule.regex.stringByReplacingMatches(in: result, options: [], range: range, withTemplate: rule.template)
        }
        return result
    }

    /// Builds a concise, sectioned, Chinese plain-text diagnostics summary with all free-text fields sanitized.
    static func build(_ input: YGDiagnosticsInput, now: Date = Date()) -> String {
        let timestampFormatter = makeTimestampFormatter()
        let timeZoneLabel = formatTimeZoneOffset(TimeZone.current, at: now)

        let appVersion = cleanField(input.appVersion, fallback: "未知")
        let osVersion = cleanField(input.osVersion, fallback: "未知")
        let phase = cleanField(input.phaseDescription, fallback: "未知")

        let nodeLine: String = {
            let cleanName = input.nodeDisplayName.map { cleanField($0, fallback: "") } ?? ""
            let cleanRegion = input.regionCode.map { cleanField($0, fallback: "") } ?? ""
            if cleanName.isEmpty {
                return "未选择"
            }
            if cleanRegion.isEmpty {
                return cleanName
            }
            return "\(cleanName) (\(cleanRegion))"
        }()

        let exitIP = input.exitIP.flatMap { value -> String? in
            let cleaned = cleanField(value, fallback: "")
            return cleaned.isEmpty ? nil : cleaned
        } ?? "未获取"

        let latencyText = input.latencyMS.map { "\($0) ms" } ?? "未测得"

        let handshakeText: String = {
            guard let handshakeTime = input.handshakeTime else { return "无" }
            let formatted = timestampFormatter.string(from: handshakeTime)
            let delta = Int(round(now.timeIntervalSince(handshakeTime)))
            if delta >= 0 {
                if delta < 60 {
                    return "\(formatted)（\(delta) 秒前）"
                }
                if delta < 3600 {
                    return "\(formatted)（\(delta / 60) 分 \(delta % 60) 秒前）"
                }
                return "\(formatted)（\(delta / 3600) 小时前）"
            }
            return formatted
        }()

        let modeText = formatMode(cleanField(input.mode, fallback: "unknown"))
        let ruleSourceText = cleanField(input.ruleSource, fallback: "未知")
        let portsText = formatPorts(mixed: input.mixedPort, http: input.httpPort, socks: input.socksPort)
        let systemProxyText = input.systemProxyEnabled ? "开启" : "关闭"
        let tunText = "\(input.tunEnabled ? "开启" : "关闭")（后台服务：\(input.helperInstalled ? "已安装" : "未安装")）"

        var geoLines: [String] = []
        if input.geoDataFiles.isEmpty {
            geoLines.append("- 无记录")
        } else {
            for file in input.geoDataFiles {
                let name = cleanField(file.name, fallback: "未知文件")
                let source = cleanField(file.source, fallback: "未知来源")
                let sizeText = formatByteCount(file.sizeBytes)
                let modifiedText = file.modifiedAt.map { timestampFormatter.string(from: $0) } ?? "无日期"
                geoLines.append("- \(name): \(sizeText) | \(source) | \(modifiedText)")
            }
        }

        let lastErrorText: String = {
            guard let raw = input.lastError else { return "无" }
            let cleaned = sanitize(raw).trimmingCharacters(in: .whitespacesAndNewlines)
            return cleaned.isEmpty ? "无" : cleaned
        }()

        var lines: [String] = [
            "=== YG VPN 诊断摘要（已脱敏）===",
            "生成时间: \(timestampFormatter.string(from: now)) (\(timeZoneLabel))",
            "",
            "[基础环境]",
            "应用版本: \(appVersion)",
            "系统版本: \(osVersion)",
            "连接状态: \(phase)",
            "",
            "[节点与链路]",
            "当前节点: \(nodeLine)",
            "出口 IP: \(exitIP)",
            "当前延迟: \(latencyText)",
            "最近握手: \(handshakeText)",
            "",
            "[代理与分流]",
            "分流模式: \(modeText)",
            "规则来源: \(ruleSourceText)（\(max(0, input.ruleCount)) 条）",
            "监听端口: \(portsText)",
            "系统代理: \(systemProxyText)",
            "TUN 模式: \(tunText)",
            "",
            "[GeoData 离线数据]"
        ]
        lines.append(contentsOf: geoLines)
        lines.append("")
        lines.append("[最近错误]")
        lines.append(lastErrorText)

        // Final idempotent pass ensures no sensitive value can slip into the exported text.
        return sanitize(lines.joined(separator: "\n"))
    }

    // MARK: - Formatting Helpers

    private static func makeRule(pattern: String, template: String) -> SanitizeRule {
        let regex = try! NSRegularExpression(pattern: pattern, options: [])
        return SanitizeRule(regex: regex, template: template)
    }

    private static func cleanField(_ raw: String, fallback: String) -> String {
        let sanitized = sanitize(raw)
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return sanitized.isEmpty ? fallback : sanitized
    }

    private static func formatMode(_ mode: String) -> String {
        switch mode.lowercased() {
        case "rule":
            return "规则分流 (rule)"
        case "all", "global":
            return "全局代理 (global)"
        case "direct":
            return "全局直连 (direct)"
        default:
            return mode
        }
    }

    private static func formatPorts(mixed: Int?, http: Int?, socks: Int?) -> String {
        var parts: [String] = []
        if let mixed {
            parts.append("混合 \(mixed)")
        }
        if let http {
            parts.append("HTTP \(http)")
        }
        if let socks {
            parts.append("SOCKS5 \(socks)")
        }
        return parts.isEmpty ? "未开启" : parts.joined(separator: " / ")
    }

    private static func formatByteCount(_ bytes: Int64) -> String {
        if bytes <= 0 {
            return "0 B"
        }
        let kb = 1024.0
        let mb = 1024.0 * 1024.0
        let value = Double(bytes)
        if value >= mb {
            return String(format: "%.2f MB", value / mb)
        }
        if value >= kb {
            return String(format: "%.1f KB", value / kb)
        }
        return "\(bytes) B"
    }

    private static func makeTimestampFormatter() -> DateFormatter {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone.current
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return formatter
    }

    private static func formatTimeZoneOffset(_ timeZone: TimeZone, at date: Date) -> String {
        let seconds = timeZone.secondsFromGMT(for: date)
        let sign = seconds >= 0 ? "+" : "-"
        let absSeconds = abs(seconds)
        let hours = absSeconds / 3600
        let minutes = (absSeconds % 3600) / 60
        return String(format: "UTC%@%02d:%02d", sign, hours, minutes)
    }
}

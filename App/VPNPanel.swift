import AppKit
import Network
import SwiftUI

enum VPNConnectionPhase {
    case idle, preparing, connecting, handshake, checkingExit, connected, recovering, retrying, disconnecting
}

struct VPNPanelState {
    var status = "正在载入…"
    var nodes: [VPNNodeOption] = []
    var selectedID = ""
    var profileName: String?
    var profileError: String?
    var phase: VPNConnectionPhase = .preparing
    var isConnected: Bool { phase == .connected }
    var showsProgress: Bool { phase != .idle && phase != .connected }
    var shouldDisconnect = false
    var canToggle = false
    var canManageNodes = false
    var exitIP: String?
    var latencyMS: Double?
    var connectedSince: Date?
    var socksPort: Int?
    var httpPort: Int?
    var mixedPort: Int?
    var routeMode: String = "rule"
    var rxBytes: UInt64 = 0
    var txBytes: UInt64 = 0
    var rxRate: Double = 0
    var txRate: Double = 0
    var handshakeDate: Date? = nil
    var diagnostic: String? = nil
    var latencySamples: [Double?] = []
    var switchingNodeName: String? {
        guard let switchingID else { return nil }
        return nodes.first { $0.id == switchingID }?.displayName
    }
    var switchingID: String?
    var nodeNotice: String?
    var ruleSnapshot: YGRuleSnapshot?
    var systemProxyActive: Bool = false
    var tunActive: Bool = false
    var tunHelperInstalled: Bool = false
    var clashSnapshotSummary: String? = nil
    var tunnelAddressSummary: String? = nil
    var account: YGAccountUIState = .signedOut

    var takeoverSummary: String {
        if tunActive && systemProxyActive { return "系统代理 · TUN" }
        if tunActive { return "TUN 已开启" }
        if systemProxyActive { return "系统代理" }
        return isConnected ? "仅本地代理" : "未接管"
    }

    var activeTakeoverTag: String? {
        if tunActive && systemProxyActive { return "系统代理 · TUN" }
        if tunActive { return "TUN 已开启" }
        if systemProxyActive { return "系统代理" }
        return nil
    }

    var activeSelection: String { switchingID ?? selectedID }

    var shortStatus: String {
        if switchingID != nil { return "切换中" }
        switch phase {
        case .idle: return "未连接"
        case .connected: return "已连接"
        case .disconnecting: return "断开中"
        case .retrying, .recovering: return "重连中"
        case .preparing, .connecting, .handshake, .checkingExit: return "连接中"
        }
    }

    func isLive(_ node: VPNNodeOption) -> Bool {
        isConnected && selectedID == node.id
    }

    var latencyColor: Color {
        let reading = latencySamples.last ?? latencyMS
        return YGPalette.latency(reading, timedOut: !latencySamples.isEmpty && reading == nil)
    }

    func timing(_ node: VPNNodeOption) -> (label: String, value: String, color: Color) {
        if node.isMaintenance {
            return ("节点状态", "维护中", YGAuthPalette.amber)
        }
        if isLive(node) {
            return ("连接延迟", latestLatency, latencyColor)
        }
        if node.measuring { return ("线路延迟", "测量中…", .secondary) }
        guard let reading = node.lineReading else { return ("线路延迟", "—", .secondary) }
        guard let ms = reading.milliseconds else {
            return ("线路延迟", "超时", YGPalette.latency(nil, timedOut: true))
        }
        return ("线路延迟", YGDisplay.latency(ms), YGPalette.latency(ms))
    }

    func timingHelp(_ node: VPNNodeOption) -> String {
        if node.isMaintenance { return "该节点正在维护中，暂不可连接" }
        if isLive(node) { return "当前连接的实时延迟" }
        let time = node.lineReading.map { " · " + $0.date.formatted(date: .omitted, time: .standard) } ?? ""
        return "这台 Mac 到节点的延迟。部分节点可能不响应测速。" + time
    }

    var selectedNode: VPNNodeOption? { nodes.first { $0.id == selectedID } }
    var hasAvailableOnlineNode: Bool { nodes.contains { $0.isConfigured && !$0.isMaintenance } }

    var publicStatus: String {
        if let name = switchingNodeName { return "正在切换至 " + name }
        if status == "已断开" { return "未连接" }
        return YGDisplay.safeText(status, fallback: "连接状态已更新")
    }

    var publicExitIP: String? {
        guard let ip = exitIP?.trimmingCharacters(in: .whitespacesAndNewlines),
              IPv4Address(ip) != nil || IPv6Address(ip) != nil else { return nil }
        return ip
    }
}

struct VPNNodeOption: Identifiable {
    let id: String
    let alias: String
    let serverLabel: String
    var isConfigured = false
    var lineReading: YGLineReading?
    var measuring = false
    var regionCode: String? = nil
    var protocolSummary: String? = nil
    var isCloudManaged = false
    var cloudStatus: String? = nil

    var isMaintenance: Bool {
        cloudStatus?.lowercased() == "maintenance"
    }

    var displayName: String {
        let name = alias.trimmingCharacters(in: .whitespacesAndNewlines)
        return YGDisplay.safeText(name, fallback: id == "tokyo3-001" ? "Japan 01" : "自定义节点")
    }

    var resolvedRegionCode: String? {
        if let explicit = YGRegion.normalizedCode(regionCode) {
            return explicit == "OTHER" ? nil : explicit
        }
        return YGRegion.infer(alias: alias, serverLabel: serverLabel, id: id)
    }
}

struct VPNNodeDraft {
    var id: String?
    var alias = ""
    var serverLabel = ""
    var profileURL: URL?
    var regionCode: String? = nil
}

struct YGNodeEdit: Identifiable {
    let id = UUID()
    let node: VPNNodeOption?
}

@MainActor
final class VPNPanelModel: ObservableObject {
    @Published var state = VPNPanelState()
    @Published var settings = YGSettings()
    @Published var nodeEditor: YGNodeEdit?
    @Published var settingsPage: YGSettingsView.Page = .overview
    /// Selected tab when settingsPage == .settings.
    @Published var settingsTab: YGSettingsTab = .general
    /// One-shot mixed-port suggestion shown in 设置 · 代理 (e.g. from the port-busy alert).
    @Published var portPrefill: Int?
    @Published var showingLoginSheet = false

    /// Single entry point for jumping into 设置. Callers then show the window themselves.
    func openSettings(tab: YGSettingsTab, portPrefill: Int? = nil) {
        settingsTab = tab
        if let portPrefill { self.portPrefill = portPrefill }
        settingsPage = .settings
    }
}

enum YGDisplay {
    static func safeText(_ text: String, fallback: String) -> String {
        if text.isEmpty || text.localizedCaseInsensitiveContains("linode")
            || text.localizedCaseInsensitiveContains("vpn-tokyo")
            || text.hasPrefix("原配置 · ") { return fallback }
        return text
    }

    static func modeName(_ mode: String) -> String {
        switch mode {
        case "rule": return "规则分流"
        case "all": return "全局代理"
        case "direct": return "全局直连"
        default: return "—"
        }
    }

    static func address(_ port: Int?, scheme: String? = nil) -> String? {
        guard let port, (1...65535).contains(port) else { return nil }
        return (scheme.map { $0 + "://" } ?? "") + "127.0.0.1:" + String(port)
    }
}

struct YGLogo: View {
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        Canvas { context, size in
            func point(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
                CGPoint(x: size.width * x / 32, y: size.height * y / 32)
            }
            let strokeColor: Color = colorScheme == .dark
                ? Color(red: 0.945, green: 0.961, blue: 0.976)
                : Color(red: 0.067, green: 0.094, blue: 0.153)
            var mark = Path()
            mark.move(to: point(6.4, 7.1))
            mark.addLine(to: point(15.9, 18))
            mark.addLine(to: point(25.6, 7.1))
            mark.move(to: point(15.9, 18))
            mark.addLine(to: point(15.9, 25.4))
            context.stroke(mark, with: .color(strokeColor), style: StrokeStyle(lineWidth: size.width * 0.105, lineCap: .round, lineJoin: .round))
            var accent = Path()
            accent.move(to: point(6.5, 14.8))
            accent.addLine(to: point(11, 20))
            context.stroke(accent, with: .color(strokeColor), style: StrokeStyle(lineWidth: size.width * 0.088, lineCap: .round))
        }
        .accessibilityLabel("YG VPN")
    }
}

struct YGStatus: View {
    let state: VPNPanelState
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        HStack(spacing: 8) {
            if state.showsProgress && !state.isConnected && !reduceMotion {
                ProgressView().controlSize(.small).accessibilityHidden(true)
            } else {
                Circle()
                    .fill(state.isConnected ? YGPalette.connected : Color.secondary)
                    .frame(width: 7, height: 7)
                    .accessibilityHidden(true)
            }
            Text(state.publicStatus)
                .font(.system(size: 14, weight: .semibold))
                .lineLimit(2).truncationMode(.middle).help(state.publicStatus)
            if state.isConnected, state.connectedSince != nil {
                YGDuration(state: state)
                    .font(.system(size: 13)).foregroundStyle(.secondary)
                    .fixedSize().help("连接时长")
            }
        }
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.16), value: state.status)
    }
}

struct YGNodeName: View {
    let node: VPNNodeOption?
    var compact = false
    var selected = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.ygTheme) private var ygTheme

    var body: some View {
        HStack(spacing: compact ? 6 : 8) {
            if let node {
                YGRegionFlag(regionCode: node.resolvedRegionCode, compact: compact)
                    .frame(width: compact ? 18 : 22, height: compact ? 12 : 14)
                    .accessibilityHidden(true)
                Text(node.displayName)
                    .fontWeight(selected ? .semibold : .medium)
                    .foregroundStyle(selected ? ygTheme.accentInk : Color.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(node.displayName)
            } else {
                Text("—")
            }
        }
        .contentTransition(.opacity)
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.16), value: node?.displayName)
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.16), value: node?.resolvedRegionCode)
    }
}

private struct YGRegionFlag: View {
    let regionCode: String?
    let compact: Bool

    var body: some View {
        let radius: CGFloat = 3
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        if regionCode == "JP" {
            shape.fill(.white)
                .overlay(Circle().fill(Color(red: 0.74, green: 0, blue: 0.18))
                    .frame(width: compact ? 6.5 : 8.5, height: compact ? 6.5 : 8.5))
                .overlay(shape.strokeBorder(Color.primary.opacity(0.14), lineWidth: 0.75))
        } else if let flag = YGRegion.flag(for: regionCode) {
            shape.fill(.white)
                .overlay {
                    Text(flag)
                        .font(.system(size: compact ? 14 : 18))
                        .minimumScaleFactor(0.5)
                        .lineLimit(1)
                }
                .clipShape(shape)
                .overlay(shape.strokeBorder(Color.primary.opacity(0.14), lineWidth: 0.75))
        } else {
            Image(systemName: "globe")
                .font(.system(size: compact ? 12 : 13))
                .foregroundStyle(.secondary)
        }
    }
}

struct YGNodeRow: View {
    let state: VPNPanelState
    let node: VPNNodeOption
    let navigationHint: String?
    let onTap: () -> Void
    let onEdit: () -> Void
    let onImport: () -> Void
    let onDelete: () -> Void
    let onDisconnect: () -> Void
    var onExport: (() -> Void)? = nil
    /// true: 38pt card in the main window grid. false: 30pt list row inside a popover module.
    var isGrid = false

    @Environment(\.ygSelectedInk) private var selectedInk
    @State private var hovering = false

    var body: some View {
        let isMaintenance = node.isMaintenance
        let selected = node.isConfigured && !isMaintenance && state.activeSelection == node.id
        let active = node.isConfigured && state.activeSelection == node.id && state.shouldDisconnect
        let timing = state.timing(node)
        let switching = state.switchingID == node.id
        let value = isMaintenance ? "维护中" : (!node.isConfigured ? "未配置" : (switching ? "切换中" : timing.value))
        let canTap = navigationHint != nil || (node.isConfigured && !isMaintenance && state.canManageNodes)
        HStack(spacing: 0) {
            Button(action: onTap) {
                HStack(spacing: 7) {
                    YGRegionFlag(regionCode: node.resolvedRegionCode, compact: true)
                        .frame(width: 16, height: 11)
                        .accessibilityHidden(true)
                    Text(node.displayName)
                        .font(.yg(isGrid ? 12 : 12.5, weight: selected ? .semibold : .medium))
                        .foregroundStyle(selected ? selectedInk : Color.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer(minLength: 4)
                    Group {
                        if isMaintenance {
                            Text("维护中")
                                .font(.yg(10.5, weight: .semibold))
                                .foregroundStyle(YGAuthPalette.amber)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Capsule().fill(YGAuthPalette.amberSoft))
                        } else if node.isConfigured && !switching {
                            Text(value)
                                .font(.yg(11.5, weight: .semibold))
                                .foregroundStyle(timing.color)
                        } else {
                            Text(value)
                                .font(.yg(11))
                                .foregroundStyle(.secondary)
                        }
                    }
                    .monospacedDigit()
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                }
                .padding(.leading, isGrid ? 11 : 8)
                .frame(maxWidth: .infinity, minHeight: isGrid ? 38 : 30, maxHeight: isGrid ? 38 : 30)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(!canTap)
            .opacity(isMaintenance ? 0.58 : (node.isConfigured ? 1 : 0.5))
            .accessibilityLabel(node.displayName)
            .accessibilityValue(isMaintenance ? "维护中" : (state.isLive(node) ? "已连接，" + value : value))
            .accessibilityHint(navigationHint ?? (isMaintenance ? "该节点正在维护中，暂不可连接" : (node.isConfigured ? "选择并连接此节点" : "从更多操作导入配置")))
            .accessibilityAddTraits(selected ? .isSelected : [])
            .help(navigationHint ?? (isMaintenance ? "该节点正在维护中，暂不可连接" : (node.isConfigured ? state.timingHelp(node) : "从右侧更多操作导入配置")))

            Menu {
                if node.isCloudManaged {
                    Button(isMaintenance ? "状态：维护中（暂不可连接）" : "云端托管节点（自动同步）") {}
                        .disabled(true)
                    if !isMaintenance && !selected && node.isConfigured {
                        Button("切换至此节点", action: onTap)
                            .disabled(!canTap)
                    }
                    if active {
                        Divider()
                        Button(state.isLive(node) ? "断开连接" : "取消连接", action: onDisconnect)
                            .disabled(!state.canToggle)
                    }
                } else {
                    Button("修改名称…", action: onEdit)
                        .disabled(!state.canManageNodes)
                    if selected {
                        Button(node.isConfigured ? "更换配置…" : "导入配置…", action: onImport)
                            .keyboardShortcut("o")
                            .disabled(!state.canManageNodes)
                    } else {
                        Button(node.isConfigured ? "更换配置…" : "导入配置…", action: onImport)
                            .disabled(!state.canManageNodes)
                    }
                    if node.isConfigured, let onExport {
                        Button("导出节点包…", action: onExport)
                            .disabled(!state.canManageNodes)
                    }
                    if active {
                        Divider()
                        Button(state.isLive(node) ? "断开连接" : "取消连接", action: onDisconnect)
                            .disabled(!state.canToggle)
                    }
                    Divider()
                    Button(role: .destructive, action: onDelete) {
                        Text(node.isConfigured ? "删除配置…" : "移除节点…")
                    }
                    .disabled(state.switchingID != nil || !state.canManageNodes)
                }
            } label: {
                Image(systemName: "ellipsis")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(.tertiary)
                    .frame(width: 24, height: 24)
                    .contentShape(Rectangle())
            }
            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
            .frame(width: 24)
            .padding(.trailing, isGrid ? 4 : 2)
            .accessibilityLabel(node.displayName + " 的选项")
            .help(node.isCloudManaged ? (isMaintenance ? "该云端节点正在维护中" : "云端托管节点选项") : "修改名称、更换或删除配置")
        }
        .modifier(YGNodeRowSurface(isGrid: isGrid, selected: selected, hovering: hovering && canTap))
        .onHover { hovering = $0 }
    }
}

private struct YGNodeRowSurface: ViewModifier {
    let isGrid: Bool
    let selected: Bool
    let hovering: Bool

    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        if isGrid {
            content
                .background {
                    if hovering && !selected {
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .fill(YGGlassTokens.wellBackground.opacity(0.6))
                    }
                }
                .modifier(YGCard(radius: 10, selected: selected))
                .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: hovering)
        } else {
            let fill: Color = {
                if selected { return ygTheme.accent.opacity(colorScheme == .dark ? 0.22 : 0.12) }
                if hovering { return YGGlassTokens.wellBackground }
                return Color.clear
            }()
            content
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(fill)
                )
                .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: selected)
                .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: hovering)
        }
    }
}

struct YGSearchField: NSViewRepresentable {
    @Binding var text: String
    var placeholder = "搜索节点别名"

    func makeCoordinator() -> Coordinator { Coordinator(text: $text) }

    func makeNSView(context: Context) -> NSSearchField {
        let field = NSSearchField()
        field.placeholderString = placeholder
        field.font = NSFont(name: "PingFangSC-Regular", size: 12.5)
        field.setAccessibilityLabel(placeholder)
        field.sendsSearchStringImmediately = true
        field.target = context.coordinator
        field.action = #selector(Coordinator.updateQuery(_:))
        field.setContentHuggingPriority(.defaultLow, for: .horizontal)
        return field
    }

    func updateNSView(_ field: NSSearchField, context: Context) {
        context.coordinator.text = $text
        if field.stringValue != text { field.stringValue = text }
    }

    final class Coordinator: NSObject {
        var text: Binding<String>
        init(text: Binding<String>) { self.text = text }

        @objc func updateQuery(_ field: NSSearchField) { text.wrappedValue = field.stringValue }
    }
}

private struct YGCopyButton: View {
    let title: String
    let value: String?

    @State private var copied = false
    @State private var copyCount = 0

    var body: some View {
        Group {
            if let value {
                Button {
                    let board = NSPasteboard.general
                    board.clearContents()
                    copied = board.setString(value, forType: .string)
                    copyCount += 1
                } label: {
                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                        .font(.system(size: 12))
                        .foregroundStyle(copied ? YGPalette.connected : Color.secondary.opacity(0.68))
                        .frame(width: 22, height: 24)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("复制" + title)
                .help(copied ? "已复制" : "复制" + title)
                .task(id: copyCount) {
                    guard copied else { return }
                    do {
                        try await Task.sleep(nanoseconds: 1_200_000_000)
                        copied = false
                    } catch { }
                }
            } else {
                Color.clear.frame(width: 22, height: 1).accessibilityHidden(true)
            }
        }
        .onChange(of: value) { _ in copied = false }
    }
}

struct YGAddressRow: View {
    let icon: String
    let title: String
    let value: String?

    var body: some View {
        HStack(spacing: 8) {
            if value?.contains("://") == true {
                address.lineLimit(1).minimumScaleFactor(0.8)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                Image(systemName: icon).font(.system(size: 13)).frame(width: 16)
                    .foregroundStyle(.secondary).accessibilityHidden(true)
                ViewThatFits(in: .horizontal) {
                    HStack(spacing: 8) {
                        rowLabel.fixedSize()
                        Spacer(minLength: 4)
                        address.fixedSize()
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        rowLabel
                        address.lineLimit(2).truncationMode(.middle)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            YGCopyButton(title: title, value: value)
        }
        .frame(minHeight: 32)
    }

    private var rowLabel: some View {
        Text(title).font(.yg(12)).foregroundStyle(.secondary)
    }

    private var address: some View {
        Text(value ?? "—").font(.yg(11.5))
            .monospacedDigit()
            .textSelection(.enabled)
    }
}

struct YGLatencyWindow {
    let count: Int
    let values: [Double]

    init(_ state: VPNPanelState) {
        let samples = state.latencySamples.suffix(60)
        count = samples.count
        values = samples.compactMap { value in
            guard let value, value.isFinite, value >= 0 else { return nil }
            return value
        }
    }

    var average: Double? { values.isEmpty ? nil : values.reduce(0, +) / Double(values.count) }
    var timeouts: String { count == 0 ? "—" : "\(count - values.count)/\(count)" }
    var label: String { count == 0 ? "等待测速" : "最近 \(count) 次" }
}

extension VPNPanelState {
    func matchingNodes(_ query: String) -> [VPNNodeOption] {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !term.isEmpty else { return nodes }
        return nodes.filter { node in
            if node.displayName.localizedStandardContains(term) || node.alias.localizedStandardContains(term) {
                return true
            }
            if let code = node.resolvedRegionCode {
                if code.localizedStandardContains(term) { return true }
                if let region = YGRegion.find(code), region.name.localizedStandardContains(term) { return true }
            }
            return false
        }
    }

    var latestLatency: String {
        if let latest = latencySamples.last {
            return latest == nil ? "超时" : YGDisplay.latency(latest)
        }
        return YGDisplay.latency(latencyMS)
    }

    private static func localClock(_ format: String) -> DateFormatter {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .autoupdatingCurrent
        formatter.dateFormat = format
        return formatter
    }

    private static let timeFormat = localClock("HH:mm:ss")
    private static let timestampFormat = localClock("yyyy-MM-dd HH:mm:ss Z")

    var localTime: String { handshakeDate.map(Self.timeFormat.string(from:)) ?? "—" }
    var handshakeText: String { handshakeDate.map(Self.timestampFormat.string(from:)) ?? "—" }
}

extension YGDisplay {
    static func latency(_ value: Double?) -> String {
        guard let value, value.isFinite, value >= 0 else { return "—" }
        if value < 1 { return "<1 ms" }
        return value.formatted(.number.precision(.fractionLength(0))) + " ms"
    }

    static func bytes(_ value: Double) -> String {
        guard value.isFinite, value >= 0 else { return "—" }
        if value < 999.5 {
            return value.rounded().formatted(.number.precision(.fractionLength(0))) + " B"
        }
        var amount = value
        var unit = "B"
        for next in ["kB", "MB", "GB", "TB", "PB", "EB"] where amount >= 1000 || (unit == "B" && amount >= 999.5) {
            amount /= 1000
            unit = next
        }
        return amount.formatted(.number.precision(.fractionLength(0...2))) + " " + unit
    }

    static func rate(_ value: Double, connected: Bool) -> String {
        guard connected, value.isFinite, value >= 0 else { return "—" }
        return bytes(value) + "/s"
    }
}

struct YGDuration: View {
    let state: VPNPanelState

    var body: some View {
        if state.isConnected, let since = state.connectedSince {
            TimelineView(.periodic(from: .now, by: 1)) { tick in
                let seconds = Int(max(0, tick.date.timeIntervalSince(since)))
                Text(String(format: "%02ld:%02ld:%02ld", seconds / 3600, seconds / 60 % 60, seconds % 60))
                    .monospacedDigit()
            }
        } else {
            Text("—")
        }
    }
}

struct VPNPanel: View {
    @ObservedObject var model: VPNPanelModel
    let onConnect: () -> Void
    let onImport: (String) -> Void
    let onSelect: (String) -> Void
    let onMeasure: (Bool) -> Void
    let onQuit: () -> Void
    let onSettings: () -> Void
    var onDelete: (String) -> Void = { _ in }
    var onQuickToggleSystemProxy: (() -> Void)? = nil
    var onQuickToggleTun: (() -> Void)? = nil
    var onSetRouteMode: ((String) -> Void)? = nil
    var onOpenLogin: (() -> Void)? = nil
    var onImportLocal: (() -> Void)? = nil
    var onSyncAccount: (() -> Void)? = nil

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage(YGThemeStore.colorKey) private var themeRaw: String = YGThemeColor.blue.rawValue
    @AppStorage(YGThemeStore.selectionInkKey) private var selectionInkRaw: String = YGSelectionInk.accent.rawValue
    private var ygTheme: YGThemeColor { YGThemeColor(rawValue: themeRaw) ?? .blue }
    private var selectedInk: Color { selectionInkRaw == YGSelectionInk.label.rawValue ? Color.primary : ygTheme.accentInk }
    private var state: VPNPanelState { model.state }

    private static let routeModes: [(id: String, title: String)] = [
        ("all", "代理"),
        ("rule", "规则"),
        ("direct", "直连"),
    ]

    private var showsSignedOutEmptyState: Bool {
        state.phase != .preparing
            && !state.account.hasSession
            && !state.nodes.contains(where: \.isConfigured)
            && !state.shouldDisconnect
    }

    private var showsNoOnlineNodesState: Bool {
        state.phase != .preparing
            && state.account.hasSession
            && !state.hasAvailableOnlineNode
            && !state.shouldDisconnect
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if showsSignedOutEmptyState {
                signedOutCard
                signedOutFooterSection
            } else if showsNoOnlineNodesState {
                if state.account.isExpired {
                    expiredSessionBanner
                }
                noOnlineNodesCard
                noticesSection
                footerSection
            } else {
                if state.account.isExpired {
                    expiredSessionBanner
                }
                headerModule
                HStack(spacing: 6) {
                    rateModule(title: "下载", symbol: "arrow.down", rate: state.rxRate)
                    rateModule(title: "上传", symbol: "arrow.up", rate: state.txRate)
                }
                routeModule
                infoModule
                noticesSection
                footerSection
            }
        }
        .font(.yg(12))
        .padding(8)
        .frame(width: 226)
        .modifier(YGWindowSurface(radius: 16))
    }

    private var noOnlineNodesCard: some View {
        let maintenanceCount = state.nodes.filter(\.isMaintenance).count
        let syncing = state.account.isSyncing
        return VStack(spacing: 7) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(maintenanceCount > 0 ? YGAuthPalette.amberSoft : ygTheme.accent.opacity(0.12))
                    .frame(width: 36, height: 36)
                Image(systemName: maintenanceCount > 0 ? "wrench.and.screwdriver" : "server.rack")
                    .font(.system(size: 16, weight: .medium))
                    .foregroundStyle(maintenanceCount > 0 ? YGAuthPalette.amber : ygTheme.accentInk)
            }
            .padding(.bottom, 1)

            Text("当前无可用在线节点")
                .font(.yg(13, weight: .semibold))
                .foregroundStyle(.primary)

            Text(maintenanceCount > 0
                 ? "已分配的 \(maintenanceCount) 个节点正在维护中，请稍后刷新重试"
                 : "管理员暂未分配在线节点，或节点已被停用")
                .font(.yg(11))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)

            Button {
                onSyncAccount?()
            } label: {
                HStack(spacing: 5) {
                    if syncing && !reduceMotion {
                        ProgressView()
                            .controlSize(.mini)
                            .scaleEffect(0.75)
                    } else {
                        Image(systemName: "arrow.triangle.2.circlepath")
                            .font(.system(size: 11, weight: .semibold))
                    }
                    Text(syncing ? "正在刷新…" : "刷新节点")
                        .font(.yg(12, weight: .semibold))
                }
                .foregroundStyle(ygTheme.buttonText)
                .frame(maxWidth: .infinity)
                .frame(height: 28)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(ygTheme.accent)
                )
                .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            }
            .buttonStyle(.plain)
            .disabled(syncing || onSyncAccount == nil)
            .opacity(syncing ? 0.72 : 1)
            .padding(.top, 3)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity)
        .modifier(YGCard(radius: 10))
    }

    private var signedOutCard: some View {
        VStack(spacing: 7) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(ygTheme.accent.opacity(0.12))
                    .frame(width: 38, height: 38)
                YGLogo()
                    .frame(width: 19, height: 19)
            }
            .padding(.bottom, 1)

            Text("登录 YG VPN")
                .font(.yg(13.5, weight: .semibold))
                .foregroundStyle(.primary)

            Text("登录后自动为本机同步专属节点与多协议配置")
                .font(.yg(11.5))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)

            Button {
                onOpenLogin?()
            } label: {
                Text("登录账号")
                    .font(.yg(12.5, weight: .semibold))
                    .foregroundStyle(ygTheme.buttonText)
                    .frame(maxWidth: .infinity)
                    .frame(height: 30)
                    .background(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(ygTheme.accent)
                    )
                    .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            }
            .buttonStyle(.plain)
            .padding(.top, 4)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity)
        .modifier(YGCard(radius: 10))
    }

    private var signedOutFooterSection: some View {
        HStack(spacing: 6) {
            Button {
                if let onImportLocal {
                    onImportLocal()
                } else {
                    onSettings()
                }
            } label: {
                Text("导入本地配置")
                    .font(.yg(12))
                    .foregroundStyle(.primary)
                    .padding(.horizontal, 8)
                    .frame(height: 24)
                    .contentShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
            }
            .buttonStyle(PopoverFooterButtonStyle())

            Spacer(minLength: 4)

            footerAction(title: "退出", shortcut: "⌘Q", action: onQuit)
                .keyboardShortcut("q")
        }
        .padding(.horizontal, 2)
    }

    private var expiredSessionBanner: some View {
        Button {
            onOpenLogin?()
        } label: {
            HStack(spacing: 4) {
                Text("登录已过期 · 本地缓存可用")
                    .font(.yg(10.5, weight: .medium))
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                Spacer(minLength: 4)
                Text("重登")
                    .font(.yg(10.5, weight: .semibold))
                    .underline()
                    .fixedSize()
            }
            .foregroundStyle(YGAuthPalette.amber)
            .padding(.horizontal, 9)
            .frame(height: 26)
            .frame(maxWidth: .infinity)
            .background(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .fill(YGAuthPalette.amberSoft)
            )
            .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
        }
        .buttonStyle(.plain)
        .help("点击重新登录账号以恢复云端同步，现有本地缓存可继续连接")
    }

    private var headerModule: some View {
        HStack(spacing: 8) {
            YGPowerButton(state: state, action: onConnect)
            VStack(alignment: .leading, spacing: 2) {
                Text(state.selectedNode?.displayName ?? "未选择节点")
                    .font(.yg(13.5, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .help(state.selectedNode?.displayName ?? "尚未添加节点")
                HStack(spacing: 5) {
                    if state.showsProgress && !state.isConnected && !reduceMotion {
                        ProgressView()
                            .controlSize(.mini)
                            .accessibilityHidden(true)
                    } else {
                        Circle()
                            .fill(state.isConnected ? YGPalette.connected : Color.secondary)
                            .frame(width: 6, height: 6)
                            .accessibilityHidden(true)
                    }
                    if state.isConnected, state.connectedSince != nil {
                        YGDuration(state: state)
                            .fixedSize()
                    } else {
                        Text(state.shortStatus)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                }
                .font(.yg(11))
                .foregroundStyle(.secondary)
                .animation(reduceMotion ? nil : .easeInOut(duration: 0.16), value: state.status)
            }
            Spacer(minLength: 4)
            if state.selectedNode?.isMaintenance == true {
                Text("维护中")
                    .font(.yg(10.5, weight: .semibold))
                    .foregroundStyle(YGAuthPalette.amber)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1.5)
                    .background(Capsule().fill(YGAuthPalette.amberSoft))
                    .lineLimit(1)
                    .fixedSize()
            } else {
                Text(state.latestLatency)
                    .font(.yg(12.5, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(state.latencyColor)
                    .lineLimit(1)
                    .fixedSize()
            }
        }
        .padding(.horizontal, 9)
        .padding(.vertical, 8)
        .modifier(YGCard(radius: 10))
    }

    private func rateModule(title: String, symbol: String, rate: Double) -> some View {
        let formatted = YGDisplay.rate(rate, connected: state.isConnected)
        let parts = formatted.split(separator: " ", maxSplits: 1).map(String.init)
        return HStack(spacing: 5) {
            Image(systemName: symbol)
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundStyle(.secondary)
            HStack(alignment: .firstTextBaseline, spacing: 2) {
                Text(parts.first ?? formatted)
                    .font(.yg(12.5, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(.primary)
                if parts.count == 2 {
                    Text(parts[1])
                        .font(.yg(10.5, weight: .medium))
                        .foregroundStyle(.secondary)
                }
            }
            .lineLimit(1)
            .minimumScaleFactor(0.85)
            Spacer(minLength: 0)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 10)
        .frame(height: 30)
        .modifier(YGCard(radius: 10))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(title)
        .accessibilityValue(formatted)
    }

    private var routeModule: some View {
        HStack(spacing: 0) {
            ForEach(Self.routeModes, id: \.id) { item in
                let selected = model.settings.mode == item.id
                Button {
                    onSetRouteMode?(item.id)
                } label: {
                    Text(item.title)
                        .font(.yg(11.5, weight: selected ? .semibold : .regular))
                        .foregroundStyle(selected ? selectedInk : Color.primary)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .background {
                            if selected {
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .fill(YGGlassTokens.segmentedActiveBackground)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                                            .strokeBorder(YGGlassTokens.hairlineSubtle, lineWidth: 0.5)
                                    )
                                    .shadow(color: .black.opacity(0.08), radius: 1.5, y: 0.5)
                            }
                        }
                        .contentShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
        .padding(2)
        .frame(height: 26)
        .background(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(YGGlassTokens.wellBackground)
                .overlay(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .strokeBorder(YGGlassTokens.hairline, lineWidth: 0.5)
                )
        )
        .animation(reduceMotion ? nil : .easeOut(duration: 0.16), value: model.settings.mode)
        .padding(4)
        .modifier(YGCard(radius: 10))
    }

    private var infoModule: some View {
        let proxyAddress = YGDisplay.address(state.mixedPort)
            ?? YGDisplay.address(state.socksPort)
            ?? YGDisplay.address(state.httpPort)

        return VStack(spacing: 0) {
            popoverAddressRow(title: "出口 IP", value: state.publicExitIP)
            rowDivider
            popoverAddressRow(title: "代理", value: proxyAddress)
        }
        .modifier(YGCard(radius: 10))
    }

    private var rowDivider: some View {
        Rectangle()
            .fill(YGGlassTokens.hairline)
            .frame(height: 1)
            .padding(.horizontal, 10)
    }

    private func popoverAddressRow(title: String, value: String?) -> some View {
        HStack(spacing: 6) {
            Text(title)
                .font(.yg(12))
                .foregroundStyle(.secondary)
            Spacer(minLength: 4)
            Text(value ?? "—")
                .font(.yg(11.5))
                .monospacedDigit()
                .foregroundStyle(value == nil ? .secondary : .primary)
                .lineLimit(1)
                .truncationMode(.middle)
                .textSelection(.enabled)
            YGCopyButton(title: title, value: value)
        }
        .padding(.horizontal, 10)
        .frame(height: 30)
    }

    @ViewBuilder private var noticesSection: some View {
        let needsImport = state.profileError == nil && state.profileName == nil && state.canManageNodes && state.selectedNode != nil
        if state.profileError != nil || needsImport || state.nodeNotice != nil {
            VStack(alignment: .leading, spacing: 4) {
                if state.profileError != nil {
                    Label("无法读取节点配置", systemImage: "exclamationmark.triangle")
                        .font(.yg(11.5))
                        .foregroundStyle(.secondary)
                } else if needsImport {
                    Button("导入配置…") { onImport(state.selectedID) }
                        .buttonStyle(.plain)
                        .font(.yg(11.5, weight: .medium))
                        .foregroundStyle(ygTheme.accentInk)
                }
                if let notice = state.nodeNotice {
                    Text(notice)
                        .font(.yg(11.5))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.horizontal, 4)
        }
    }

    private var footerSection: some View {
        HStack(spacing: 4) {
            footerAction(title: "主界面", shortcut: "⌘,") {
                model.settingsPage = .overview
                onSettings()
            }
            .keyboardShortcut(",")

            Spacer(minLength: 2)

            if state.account.hasSession, let onSyncAccount {
                Button(action: onSyncAccount) {
                    HStack(spacing: 3.5) {
                        if state.account.isSyncing && !reduceMotion {
                            ProgressView()
                                .controlSize(.mini)
                                .scaleEffect(0.68)
                                .frame(width: 11, height: 11)
                        } else {
                            Image(systemName: "arrow.triangle.2.circlepath")
                                .font(.system(size: 10.5, weight: .medium))
                        }
                        Text(state.account.isSyncing ? "同步" : "刷新")
                            .font(.yg(11.5))
                    }
                    .foregroundStyle(state.account.isSyncing ? .secondary : .primary)
                    .padding(.horizontal, 6)
                    .frame(height: 24)
                    .contentShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                }
                .buttonStyle(PopoverFooterButtonStyle())
                .disabled(state.account.isSyncing)
                .help("从云端刷新节点与状态")
                .accessibilityLabel("从云端刷新节点")

                Spacer(minLength: 2)
            }

            footerAction(title: "退出", shortcut: "⌘Q", action: onQuit)
                .keyboardShortcut("q")
        }
        .padding(.horizontal, 2)
    }

    private func footerAction(title: String, shortcut: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 4) {
                Text(title)
                    .font(.yg(12))
                    .foregroundStyle(.primary)
                Text(shortcut)
                    .font(.yg(11))
                    .foregroundStyle(.tertiary)
            }
            .padding(.horizontal, 8)
            .frame(height: 24)
            .contentShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        }
        .buttonStyle(PopoverFooterButtonStyle())
    }
}

private struct PopoverFooterButtonStyle: ButtonStyle {
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(configuration.isPressed || hovering ? YGGlassTokens.wellBackground : Color.clear)
            )
            .onHover { hovering = $0 }
    }
}

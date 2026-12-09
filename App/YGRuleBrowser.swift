import SwiftUI

struct YGAIPriorityRules: View {
    @Binding var enabled: Bool
    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.ygSelectedInk) private var selectedInk

    private struct Policy: Decodable {
        let bundles: [String]
        let domains: [String]
    }

    private struct Group {
        let name: String
        let apps: [String]
        let domains: [String]
    }

    // Group for presentation only. Both engines use the same union of matches.
    // Keep newly added conditions visible even before they have a group name.
    private static let groups: [Group] = {
        guard let url = Bundle.main.url(forResource: "ai-policy", withExtension: "json"),
              let data = try? Data(contentsOf: url),
              let policy = try? JSONDecoder().decode(Policy.self, from: data) else { return [] }

        let classify: (String) -> String = { value in
            let name = value.lowercased()
            if name.contains("gemini") || name.hasPrefix("aistudio.") ||
                name.hasPrefix("generativelanguage.") || name.hasPrefix("businessaicode.") { return "Gemini" }
            if name.contains("antigravity") || name.contains("cloudcode-pa.") { return "Antigravity" }
            if name.contains("chatgpt") || name.hasPrefix("openai.") ||
                name.hasPrefix("oaistatic.") || name.hasPrefix("oaiusercontent.") { return "ChatGPT" }
            return "其他"
        }

        return ["Gemini", "Antigravity", "ChatGPT", "其他"].compactMap { name in
            let apps = policy.bundles.filter { classify($0) == name }
            let domains = policy.domains.filter { classify($0) == name }
            guard !apps.isEmpty || !domains.isEmpty else { return nil }
            return Group(name: name, apps: apps, domains: domains)
        }
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Text("AI 应用优先走 VPN")
                    .font(.yg(13, weight: .semibold))
                Spacer()
                Toggle("AI 应用优先走 VPN", isOn: $enabled)
                    .labelsHidden()
                    .toggleStyle(YGSwitchStyle(size: .small))
            }
            .frame(minHeight: 36)

            if Self.groups.isEmpty {
                Rectangle().fill(YGGlassTokens.hairline).frame(height: 1)
                Text("无法读取应用内的 AI 规则清单")
                    .font(.yg(12))
                    .foregroundStyle(.secondary)
                    .padding(.vertical, 8)
            }

            ForEach(Self.groups, id: \.name) { group in
                Rectangle().fill(YGGlassTokens.hairline).frame(height: 1)
                DisclosureGroup {
                    VStack(alignment: .leading, spacing: 4) {
                        if !group.apps.isEmpty {
                            Text("应用  " + group.apps.map { ($0 as NSString).deletingPathExtension }.joined(separator: "、"))
                                .help("也包括这些应用的后台服务")
                        }
                        if !group.domains.isEmpty {
                            Text("域名  " + group.domains.joined(separator: "、"))
                                .help("包括子域名")
                        }
                    }
                    .font(.yg(11.5))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 6)
                } label: {
                    HStack(spacing: 8) {
                        Text(group.name)
                            .font(.yg(12.5, weight: .medium))
                            .frame(width: 92, alignment: .leading)
                        Text("\(group.apps.count + group.domains.count) 个条件")
                            .font(.yg(11.5))
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text(enabled ? "代理" : "按规则")
                            .font(.yg(11, weight: enabled ? .semibold : .medium))
                            .foregroundStyle(enabled ? selectedInk : Color.secondary)
                            .padding(.horizontal, 7)
                            .frame(height: 18)
                            .background(
                                Capsule()
                                    .fill(enabled ? ygTheme.accent.opacity(0.12) : YGGlassTokens.wellBackground)
                            )
                    }
                    .frame(minHeight: 28)
                }
            }
        }
        .padding(.horizontal, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .modifier(YGCard(radius: 12))
    }
}

struct YGClashRuleBrowser: View {
    let snapshot: YGRuleSnapshot?
    var reloadToken: Int = 0
    var emptyHint: String? = nil
    var fallbackToOfflineClashSnapshot: Bool = true
    @Binding var externalQuery: String
    var customRuleCount: Int = 0
    var canEditCustomRules: Bool = false
    var selectedCustomIndex: Int? = nil
    var onSelectCustomIndex: ((Int?) -> Void)? = nil
    var onAddCustomRule: (() -> Void)? = nil
    var onEditCustomRule: ((Int) -> Void)? = nil
    var onRemoveCustomRule: ((Int) -> Void)? = nil

    init(snapshot: YGRuleSnapshot?,
         reloadToken: Int = 0,
         emptyHint: String? = nil,
         fallbackToOfflineClashSnapshot: Bool = true,
         externalQuery: Binding<String> = .constant(""),
         customRuleCount: Int = 0,
         canEditCustomRules: Bool = false,
         selectedCustomIndex: Int? = nil,
         onSelectCustomIndex: ((Int?) -> Void)? = nil,
         onAddCustomRule: (() -> Void)? = nil,
         onEditCustomRule: ((Int) -> Void)? = nil,
         onRemoveCustomRule: ((Int) -> Void)? = nil) {
        self.snapshot = snapshot
        self.reloadToken = reloadToken
        self.emptyHint = emptyHint
        self.fallbackToOfflineClashSnapshot = fallbackToOfflineClashSnapshot
        _externalQuery = externalQuery
        self.customRuleCount = customRuleCount
        self.canEditCustomRules = canEditCustomRules
        self.selectedCustomIndex = selectedCustomIndex
        self.onSelectCustomIndex = onSelectCustomIndex
        self.onAddCustomRule = onAddCustomRule
        self.onEditCustomRule = onEditCustomRule
        self.onRemoveCustomRule = onRemoveCustomRule
    }

    var body: some View {
        RuleSource(
            snapshot: snapshot,
            reloadToken: reloadToken,
            emptyHint: emptyHint,
            fallbackToOfflineClashSnapshot: fallbackToOfflineClashSnapshot,
            externalQuery: $externalQuery,
            customRuleCount: customRuleCount,
            canEditCustomRules: canEditCustomRules,
            selectedCustomIndex: selectedCustomIndex,
            onSelectCustomIndex: onSelectCustomIndex,
            onAddCustomRule: onAddCustomRule,
            onEditCustomRule: onEditCustomRule,
            onRemoveCustomRule: onRemoveCustomRule
        )
        // Discard the old list immediately on connect, disconnect or reload.
        .id(snapshot?.id)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .modifier(YGCard(radius: 12))
    }
}

private struct RuleSource: View {
    let snapshot: YGRuleSnapshot?
    let reloadToken: Int
    let emptyHint: String?
    let fallbackToOfflineClashSnapshot: Bool
    @Binding var externalQuery: String
    let customRuleCount: Int
    let canEditCustomRules: Bool
    let selectedCustomIndex: Int?
    let onSelectCustomIndex: ((Int?) -> Void)?
    let onAddCustomRule: (() -> Void)?
    let onEditCustomRule: ((Int) -> Void)?
    let onRemoveCustomRule: ((Int) -> Void)?

    @State private var revision = 0
    @State private var loaded: YGRuleSnapshot?
    @State private var rows: [YGRuleSnapshot.Rule] = []
    @State private var hiddenCount = 0
    @State private var failed = false

    private var loadKey: String { "\(revision)-\(reloadToken)" }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if let loaded {
                RuleList(
                    rows: rows,
                    aiRuleOffset: loaded.aiEnabled == true ? YGRuleEngine.aiRuleCount : 0,
                    hiddenCount: hiddenCount,
                    isSubscriptionSnapshot: loaded.source.hasPrefix("subscription:"),
                    query: $externalQuery,
                    customRuleCount: customRuleCount,
                    canEditCustomRules: canEditCustomRules,
                    selectedCustomIndex: selectedCustomIndex,
                    onSelectCustomIndex: onSelectCustomIndex,
                    onAddCustomRule: onAddCustomRule,
                    onEditCustomRule: onEditCustomRule,
                    onRemoveCustomRule: onRemoveCustomRule
                )
                .id(loaded.id)
            } else if failed {
                VStack(spacing: 8) {
                    Text(snapshot == nil
                         ? (emptyHint ?? "尚未导入离线规则副本，请在 设置 · 高级 中导入")
                         : "无法读取规则，请重新连接")
                        .font(.yg(12))
                        .foregroundStyle(.secondary)
                    if snapshot == nil {
                        Button("重试") { revision += 1 }
                            .controlSize(.small)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .padding(16)
            } else {
                ProgressView("正在读取规则…")
                    .controlSize(.small)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .padding(16)
            }
        }
        .task(id: loadKey) {
            loaded = nil
            rows = []
            failed = false
            do {
                let current: YGRuleSnapshot
                if let snapshot { current = snapshot }
                else if fallbackToOfflineClashSnapshot, let offline = YGRuleEngine.loadClashSnapshotRules() { current = offline }
                else { failed = true; return }
                let rules = try await current.rules.value
                guard !Task.isCancelled else { return }
                rows = rules
                hiddenCount = rules.lazy.filter { $0.condition == "已隐藏" }.count
                loaded = current
            } catch {
                if !Task.isCancelled { failed = true }
            }
        }
    }
}

private extension YGRuleSnapshot.Rule {
    var displayKind: String {
        switch kind {
        case "DOMAIN": return "域名"
        case "DOMAIN-SUFFIX": return "域名后缀"
        case "DOMAIN-KEYWORD": return "域名关键词"
        case "DOMAIN-WILDCARD", "DOMAIN-REGEX": return "域名匹配"
        case "IP-CIDR", "IP-CIDR6": return "IP 网段"
        case "IP-SUFFIX": return "IP 后缀"
        case "GEOIP": return "IP 地区"
        case "GEOSITE": return "网站分类"
        case "IP-ASN": return "网络编号"
        case "PROCESS-NAME", "PROCESS-NAME-REGEX", "PROCESS-NAME-WILDCARD": return "应用名称"
        case "PROCESS-PATH", "PROCESS-PATH-REGEX", "PROCESS-PATH-WILDCARD": return "应用"
        case "RULE-SET": return "规则集"
        case "DST-PORT": return "目标端口"
        case "NETWORK": return "连接类型"
        case "AND": return "全部满足"
        case "OR": return "任一满足"
        case "NOT": return "排除"
        case "MATCH": return "默认"
        default: return kind
        }
    }

    var displayCondition: String {
        if kind == "MATCH" {
            return condition.contains("→") ? condition : "其他请求"
        }
        if kind == "PROCESS-PATH-REGEX", condition.contains("Gemini"), condition.contains("Antigravity") {
            return "AI 应用清单"
        }
        let option = ",no-resolve"
        return condition.hasSuffix(option) ? String(condition.dropLast(option.count)) : condition
    }
}

private struct RuleList: View {
    typealias Action = YGRuleSnapshot.Action
    let rows: [YGRuleSnapshot.Rule]
    let aiRuleOffset: Int
    let hiddenCount: Int
    let isSubscriptionSnapshot: Bool
    @Binding var query: String
    let customRuleCount: Int
    let canEditCustomRules: Bool
    let selectedCustomIndex: Int?
    let onSelectCustomIndex: ((Int?) -> Void)?
    let onAddCustomRule: (() -> Void)?
    let onEditCustomRule: ((Int) -> Void)?
    let onRemoveCustomRule: ((Int) -> Void)?

    @State private var matches: [YGRuleSnapshot.Rule]?
    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.ygSelectedInk) private var selectedInk
    @Environment(\.colorScheme) private var colorScheme

    private var results: [YGRuleSnapshot.Rule] { matches ?? rows }

    private func customIndex(for row: YGRuleSnapshot.Rule) -> Int? {
        guard canEditCustomRules, customRuleCount > 0 else { return nil }
        let zeroBased = row.id - 1 - aiRuleOffset
        guard zeroBased >= 0, zeroBased < customRuleCount else { return nil }
        return zeroBased
    }

    private func sourceLabel(for row: YGRuleSnapshot.Rule) -> String {
        if row.id <= aiRuleOffset { return "AI 优先" }
        if customIndex(for: row) != nil { return "自定义" }
        return isSubscriptionSnapshot ? "订阅" : "内置"
    }

    private func actionTag(_ action: Action) -> some View {
        let isProxy = action == .proxy
        let title: String = {
            switch action {
            case .proxy: return "代理"
            case .direct: return "直连"
            default: return action.title
            }
        }()
        return Text(title)
            .font(.yg(11, weight: isProxy ? .semibold : .medium))
            .foregroundStyle(isProxy ? selectedInk : Color.secondary)
            .padding(.horizontal, 7)
            .frame(height: 18)
            .background(
                Capsule()
                    .fill(isProxy ? ygTheme.accent.opacity(0.12) : YGGlassTokens.wellBackground)
            )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                Text("顺序").frame(width: 36, alignment: .leading)
                Text("类型").frame(width: 72, alignment: .leading)
                Text(matches == nil ? "匹配条件" : "匹配条件 · \(results.count.formatted()) 条")
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text("来源").frame(width: 52, alignment: .leading)
                Text("动作").frame(width: 48, alignment: .trailing)
            }
            .font(.yg(11, weight: .semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 12)
            .frame(height: 26)
            .overlay(alignment: .bottom) {
                Rectangle().fill(YGGlassTokens.hairline).frame(height: 0.5)
            }

            if results.isEmpty {
                Text("没有符合条件的规则")
                    .font(.yg(12))
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(results.enumerated()), id: \.element.id) { index, rule in
                            let customIdx = customIndex(for: rule)
                            let isRowSelected = customIdx != nil && customIdx == selectedCustomIndex
                            let altFill = colorScheme == .dark
                                ? Color.white.opacity(0.025)
                                : Color.black.opacity(0.02)

                            HStack(spacing: 8) {
                                Text(verbatim: String(rule.id))
                                    .font(.ygMono(11))
                                    .monospacedDigit()
                                    .foregroundStyle(.tertiary)
                                    .frame(width: 36, alignment: .leading)
                                Text(rule.displayKind)
                                    .font(.yg(12))
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .help(rule.kind)
                                    .frame(width: 72, alignment: .leading)
                                if rule.condition == "已隐藏" {
                                    HStack(spacing: 4) {
                                        Image(systemName: "eye.slash").font(.system(size: 10.5))
                                        Text("已隐藏")
                                    }
                                    .font(.yg(11.5))
                                    .foregroundStyle(.secondary)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .help("此规则包含本机隐私条件，展示时已隐藏，仍按原顺序执行")
                                } else {
                                    Text(verbatim: rule.displayCondition)
                                        .font(.yg(11.5))
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                        .help(rule.condition)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                                Text(sourceLabel(for: rule))
                                    .font(.yg(11))
                                    .foregroundStyle(.tertiary)
                                    .frame(width: 52, alignment: .leading)
                                actionTag(rule.action)
                                    .frame(width: 48, alignment: .trailing)
                                    .help(rule.action.rawValue)
                            }
                            .padding(.horizontal, 12)
                            .frame(height: 26)
                            .background(
                                isRowSelected
                                    ? ygTheme.accent.opacity(0.12)
                                    : (index.isMultiple(of: 2) ? Color.clear : altFill)
                            )
                            .contentShape(Rectangle())
                            .onTapGesture {
                                guard let customIdx else { return }
                                if selectedCustomIndex == customIdx {
                                    onEditCustomRule?(customIdx)
                                } else {
                                    onSelectCustomIndex?(customIdx)
                                }
                            }
                            .contextMenu {
                                if let customIdx {
                                    Button("编辑规则…") { onEditCustomRule?(customIdx) }
                                    Button("删除规则", role: .destructive) { onRemoveCustomRule?(customIdx) }
                                }
                            }
                        }
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }

            if onAddCustomRule != nil || hiddenCount > 0 {
                Rectangle().fill(YGGlassTokens.hairline).frame(height: 0.5)
                HStack(spacing: 0) {
                    if let onAddCustomRule {
                        Button(action: onAddCustomRule) {
                            Image(systemName: "plus")
                                .font(.system(size: 11, weight: .medium))
                                .frame(width: 26, height: 22)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(!canEditCustomRules)
                        .help("添加自定义规则")

                        Rectangle()
                            .fill(YGGlassTokens.hairline)
                            .frame(width: 1, height: 14)

                        Button {
                            if let selectedCustomIndex {
                                onRemoveCustomRule?(selectedCustomIndex)
                            }
                        } label: {
                            Image(systemName: "minus")
                                .font(.system(size: 11, weight: .medium))
                                .frame(width: 26, height: 22)
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .disabled(!canEditCustomRules || selectedCustomIndex == nil)
                        .help("删除所选自定义规则")
                    }
                    if hiddenCount > 0 {
                        Text("已隐藏 \(hiddenCount) 条敏感条件")
                            .font(.yg(11))
                            .foregroundStyle(.tertiary)
                            .padding(.leading, 8)
                    }
                    Spacer(minLength: 8)
                    Text("+ / − 编辑自定义规则 · 按顺序使用第一条匹配的规则")
                        .font(.yg(11))
                        .foregroundStyle(.tertiary)
                        .lineLimit(1)
                }
                .padding(.horizontal, 4)
                .padding(.trailing, 8)
                .frame(height: 26)
            }
        }
        .task(id: query) {
            let needle = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if needle.isEmpty {
                matches = nil
                return
            }
            do {
                try await Task.sleep(for: .milliseconds(120))
            } catch {
                return
            }
            guard !Task.isCancelled else { return }
            let sourceRows = rows
            let worker = Task.detached(priority: .userInitiated) { () -> [YGRuleSnapshot.Rule] in
                var matched: [YGRuleSnapshot.Rule] = []
                for row in sourceRows {
                    if Task.isCancelled { return [] }
                    if row.searchText.contains(needle)
                        || row.displayKind.lowercased().contains(needle)
                        || row.displayCondition.lowercased().contains(needle) {
                        matched.append(row)
                    }
                }
                return matched
            }
            let filtered = await withTaskCancellationHandler {
                await worker.value
            } onCancel: {
                worker.cancel()
            }
            guard !Task.isCancelled else { return }
            matches = filtered
        }
    }
}

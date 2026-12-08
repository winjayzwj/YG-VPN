import AppKit
import SwiftUI

@MainActor
struct YGProxyGroupsView: View {
    @ObservedObject var model: VPNPanelModel
    @Binding var globalQuery: String

    // Company-assigned single-node callbacks
    let onSelectNode: ((String) -> Void)?
    let onImportNodeConfig: ((String) -> Void)?
    let onMeasureNodes: (Bool) -> Void
    let onToggleConnection: (() -> Void)?
    let onSaveNode: ((VPNNodeDraft) throws -> Void)?
    let onDeleteNode: (String) -> Void
    let onExportNode: ((String) -> Void)?
    let onImportSingleConfig: (() -> Void)?
    let onRefreshNodes: (() -> Void)?
    let onDeleteNodeGroup: ((String) -> Void)?

    // Subscription proxy-group callbacks
    let onSelectProxyInGroup: ((String, String) -> Void)?
    let onMeasureProxyGroup: ((String, [String]) -> Void)?
    let onMeasureSingleProxy: ((String) -> Void)?
    let onToggleGroupCollapsed: ((String) -> Void)?
    let onSetCategoryFilter: ((YGProxyGroupCategory) -> Void)?
    let onOpenSubscriptions: (() -> Void)?
    var onRetryLoadSubscription: (() -> Void)? = nil

    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.ygSelectedInk) private var selectedInk
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var groupSearchVisible: Set<String> = []
    @State private var groupQueries: [String: String] = [:]
    @State private var highlightedAnchorID: String?
    @State private var highlightTick = 0

    private var state: VPNPanelState { model.state }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let notice = state.nodeNotice, !notice.isEmpty {
                Text(notice)
                    .font(.yg(11.5))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 2)
            }

            if (state.isCompanyAssignedActive || state.activeSubscriptionParsed != nil),
               let err = state.subscriptionError, !err.isEmpty {
                Text(err)
                    .font(.yg(11.5))
                    .foregroundStyle(YGPalette.destructive)
                    .padding(.horizontal, 2)
            }

            if state.isCompanyAssignedActive {
                companyAssignedContent
            } else {
                subscriptionGroupsContent
            }

            latencyLegendBar
        }
        .task(id: highlightTick) {
            guard highlightedAnchorID != nil else { return }
            do {
                try await Task.sleep(nanoseconds: 1_200_000_000)
                highlightedAnchorID = nil
            } catch {}
        }
    }

    // MARK: - Company Assigned Mode (Proxies Group Card Style)

    @ViewBuilder
    private var companyAssignedContent: some View {
        let allNodes = state.matchingNodes(globalQuery)

        if allNodes.isEmpty && !globalQuery.isEmpty {
            emptyStateCard(
                icon: "magnifyingglass",
                title: "没有匹配的节点",
                subtitle: "试试更换搜索关键词或清空筛选条件"
            )
            Spacer(minLength: 0)
        } else if state.nodes.isEmpty {
            VStack(spacing: 8) {
                ZStack {
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(ygTheme.accent.opacity(0.11))
                        .frame(width: 36, height: 36)
                    Image(systemName: "server.rack")
                        .font(.system(size: 16, weight: .medium))
                        .foregroundStyle(ygTheme.accentInk)
                }
                VStack(spacing: 3) {
                    Text("暂无可用节点")
                        .font(.yg(13.5, weight: .semibold))
                    Text(state.account.hasSession
                         ? "管理员尚未给当前账号分配在线节点，你也可以导入本地单节点配置或切换至其他订阅"
                         : "请登录公司账号同步节点，或点击「订阅」导入 Clash 订阅链接")
                        .font(.yg(11.5))
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                HStack(spacing: 8) {
                    if state.account.hasSession {
                        Button {
                            onRefreshNodes?()
                        } label: {
                            Text(state.account.isSyncing ? "同步中…" : "立即刷新")
                        }
                        .buttonStyle(YGProminentButtonStyle(compact: true))
                        .disabled(state.account.isSyncing)
                    } else if let onOpenSubscriptions {
                        Button("前往订阅页", action: onOpenSubscriptions)
                            .buttonStyle(YGProminentButtonStyle(compact: true))
                    }
                    if let onImportSingleConfig {
                        Button("导入单节点配置", action: onImportSingleConfig)
                            .buttonStyle(.plain)
                            .font(.yg(11.5, weight: .medium))
                            .foregroundStyle(ygTheme.accentInk)
                            .disabled(!state.canManageNodes)
                    }
                    if onSaveNode != nil {
                        Button("新增节点") {
                            model.nodeEditor = YGNodeEdit(node: nil)
                        }
                        .buttonStyle(.plain)
                        .font(.yg(11.5, weight: .medium))
                        .foregroundStyle(.secondary)
                        .disabled(!state.canManageNodes)
                    }
                }
                .padding(.top, 2)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .frame(maxWidth: .infinity)
            .modifier(YGCard(radius: 12))
            Spacer(minLength: 0)
        } else {
            let grouped = state.groupedNodes(matching: globalQuery)
            ScrollViewReader { proxy in
                ScrollView(.vertical, showsIndicators: true) {
                    VStack(alignment: .leading, spacing: 10) {
                        companyPrimaryGroupCard(
                            groupKey: "Proxies",
                            title: "Proxies",
                            nodes: sortedCompanyNodes(allNodes),
                            scrollProxy: proxy
                        )

                        // Lightweight single-node & legacy group actions bar
                        companyQuickActionsRow(legacyGroups: grouped.filter { !$0.isCompany && $0.groupName != nil })
                    }
                    .padding(.bottom, 6)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            }
            .onAppear { onMeasureNodes(false) }
            .onChange(of: state.selectedID) { _ in onMeasureNodes(false) }
            .onChange(of: state.isConnected) { _ in onMeasureNodes(false) }
        }
    }

    private func companyPrimaryGroupCard(
        groupKey: String,
        title: String,
        nodes: [VPNNodeOption],
        scrollProxy: ScrollViewProxy
    ) -> some View {
        let localQuery = groupQueries[groupKey] ?? ""
        let visibleNodes: [VPNNodeOption] = {
            let term = localQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !term.isEmpty else { return nodes }
            return nodes.filter { node in
                node.displayName.localizedStandardContains(term)
                    || node.alias.localizedStandardContains(term)
                    || (node.protocolSummary?.localizedStandardContains(term) == true)
            }
        }()
        let isCollapsed = state.collapsedProxyGroups.contains(groupKey) && globalQuery.isEmpty && localQuery.isEmpty
        let isMeasuring = state.nodes.contains(where: \.measuring)
        let currentName = state.selectedNode?.displayName ?? "未选择"
        let columns = [GridItem(.adaptive(minimum: 185, maximum: 240), spacing: 8)]

        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                Button {
                    withAnimation(YGMotion.layout(reduced: reduceMotion)) {
                        onToggleGroupCollapsed?(groupKey)
                    }
                } label: {
                    HStack(spacing: 8) {
                        ZStack {
                            RoundedRectangle(cornerRadius: 7, style: .continuous)
                                .fill(ygTheme.accent.opacity(0.12))
                                .frame(width: 26, height: 26)
                            Image(systemName: "building.2")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(ygTheme.accentInk)
                        }
                        VStack(alignment: .leading, spacing: 1.5) {
                            HStack(spacing: 5) {
                                Text(title)
                                    .font(.yg(13, weight: .semibold))
                                    .foregroundStyle(.primary)
                                Text("\(visibleNodes.count)")
                                    .font(.yg(10, weight: .medium))
                                    .monospacedDigit()
                                    .foregroundStyle(.tertiary)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1)
                                    .background(Capsule().fill(YGGlassTokens.wellBackground))
                            }
                            Text("Selector · \(currentName)")
                                .font(.yg(11))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }
                        Spacer(minLength: 4)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                HStack(spacing: 2) {
                    groupActionButton(
                        symbol: "magnifyingglass",
                        active: groupSearchVisible.contains(groupKey),
                        help: "在组内搜索节点"
                    ) {
                        if groupSearchVisible.contains(groupKey) {
                            groupSearchVisible.remove(groupKey)
                            groupQueries[groupKey] = ""
                        } else {
                            if isCollapsed { onToggleGroupCollapsed?(groupKey) }
                            groupSearchVisible.insert(groupKey)
                        }
                    }

                    groupActionButton(
                        symbol: "scope",
                        active: false,
                        disabled: state.selectedID.isEmpty,
                        help: "定位当前选中节点"
                    ) {
                        let targetID = "company-node::\(state.selectedID)"
                        if isCollapsed { onToggleGroupCollapsed?(groupKey) }
                        DispatchQueue.main.async {
                            withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.22)) {
                                scrollProxy.scrollTo(targetID, anchor: .center)
                            }
                            highlightedAnchorID = targetID
                            highlightTick += 1
                        }
                    }

                    groupActionButton(
                        symbol: "bolt.horizontal",
                        spinning: isMeasuring,
                        disabled: !state.hasAvailableOnlineNode || isMeasuring,
                        help: "测速全部节点"
                    ) {
                        onMeasureNodes(true)
                    }

                    groupActionButton(
                        symbol: "chevron.right",
                        active: false,
                        rotation: .degrees(isCollapsed ? 0 : 90),
                        help: isCollapsed ? "展开分组" : "折叠分组"
                    ) {
                        withAnimation(YGMotion.layout(reduced: reduceMotion)) {
                            onToggleGroupCollapsed?(groupKey)
                        }
                    }
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)

            if groupSearchVisible.contains(groupKey) && !isCollapsed {
                HStack(spacing: 6) {
                    YGSearchField(text: Binding(
                        get: { groupQueries[groupKey] ?? "" },
                        set: { groupQueries[groupKey] = $0 }
                    ), placeholder: "筛选组内节点…")
                    .frame(height: 24)
                }
                .padding(.horizontal, 12)
                .padding(.bottom, 8)
            }

            if !isCollapsed {
                Rectangle()
                    .fill(YGGlassTokens.hairline)
                    .frame(height: 1)
                    .padding(.horizontal, 12)

                if visibleNodes.isEmpty {
                    Text("没有匹配的节点")
                        .font(.yg(11.5))
                        .foregroundStyle(.secondary)
                        .padding(12)
                } else {
                    LazyVGrid(columns: columns, spacing: 8) {
                        ForEach(visibleNodes) { node in
                            let anchorID = "company-node::\(node.id)"
                            companyNodeCard(node, highlighted: highlightedAnchorID == anchorID)
                                .id(anchorID)
                        }
                    }
                    .padding(12)
                }
            }
        }
        .modifier(YGCard(radius: 12))
    }

    private func companyNodeCard(_ node: VPNNodeOption, highlighted: Bool) -> some View {
        let isMaintenance = node.isMaintenance
        let selected = node.isConfigured && !isMaintenance && state.activeSelection == node.id
        let active = node.isConfigured && state.activeSelection == node.id && state.shouldDisconnect
        let timing = state.timing(node)
        let switching = state.switchingID == node.id
        let canTap = node.isConfigured && !isMaintenance && state.canManageNodes
        let protoTag: String = {
            if node.isCloudManaged { return node.protocolSummary ?? "公司节点" }
            if let g = node.groupName, !g.isEmpty { return g }
            return node.protocolSummary ?? (node.isConfigured ? "本地节点" : "未配置")
        }()

        return ZStack(alignment: .trailing) {
            Button {
                onSelectNode?(node.id)
            } label: {
                VStack(alignment: .leading, spacing: 3) {
                    HStack(spacing: 5) {
                        YGRegionFlag(regionCode: node.resolvedRegionCode, compact: true)
                            .frame(width: 15, height: 10.5)
                        Text(node.displayName)
                            .font(.yg(13, weight: selected ? .semibold : .medium))
                            .foregroundStyle(selected ? selectedInk : Color.primary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                        Spacer(minLength: 2)
                        if selected {
                            Image(systemName: "checkmark.circle.fill")
                                .font(.system(size: 10.5))
                                .foregroundStyle(selectedInk)
                        }
                    }

                    HStack(spacing: 4) {
                        Text(protoTag)
                            .font(.yg(11))
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                        Spacer(minLength: 4)
                        if isMaintenance {
                            Text("维护中")
                                .font(.yg(11, weight: .semibold))
                                .foregroundStyle(YGAuthPalette.amber)
                                .padding(.horizontal, 4.5)
                                .padding(.vertical, 0.5)
                                .background(Capsule().fill(YGAuthPalette.amberSoft))
                        } else if switching {
                            Text("切换中")
                                .font(.yg(11.5))
                                .foregroundStyle(.secondary)
                        } else if state.isLive(node) {
                            YGTelemetryLatencyText(
                                isConnected: true,
                                telemetry: model.telemetry,
                                font: .ygMono(11.5, weight: .semibold)
                            )
                        } else if node.isConfigured {
                            Text(timing.value)
                                .font(.ygMono(11.5, weight: .semibold))
                                .monospacedDigit()
                                .foregroundStyle(timing.color)
                        } else {
                            Text("未配置")
                                .font(.yg(11.5))
                                .foregroundStyle(.tertiary)
                        }
                    }
                }
                .padding(.leading, 9)
                .padding(.trailing, 27)
                .padding(.vertical, 7)
                .frame(maxWidth: .infinity, alignment: .leading)
                .modifier(YGInsetProxyTileSurface(selected: selected, highlighted: highlighted, enabled: canTap))
                .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
            }
            .buttonStyle(YGSelectableCardButtonStyle(scale: 0.985))
            .disabled(!canTap)
            .opacity(isMaintenance ? 0.58 : (node.isConfigured ? 1 : 0.55))
            .help(state.timingHelp(node))

            Menu {
                if node.isCloudManaged {
                    Button(isMaintenance ? "状态：维护中（暂不可连接）" : "公司分配节点（自动同步）") {}
                        .disabled(true)
                    if !isMaintenance && !selected && node.isConfigured {
                        Button("切换至此节点") { onSelectNode?(node.id) }
                            .disabled(!canTap)
                    }
                    if active {
                        Divider()
                        Button(state.isLive(node) ? "断开连接" : "取消连接") { onToggleConnection?() }
                            .disabled(!state.canToggle)
                    }
                } else {
                    Button("编辑节点…") { model.nodeEditor = YGNodeEdit(node: node) }
                        .disabled(!state.canManageNodes)
                    Button(node.isConfigured ? "更换配置…" : "导入配置…") { onImportNodeConfig?(node.id) }
                        .disabled(!state.canManageNodes)
                    if node.isConfigured, let onExportNode {
                        Button("导出节点包…") { onExportNode(node.id) }
                            .disabled(!state.canManageNodes)
                    }
                    if active {
                        Divider()
                        Button(state.isLive(node) ? "断开连接" : "取消连接") { onToggleConnection?() }
                            .disabled(!state.canToggle)
                    }
                    Divider()
                    Button(role: .destructive) {
                        onDeleteNode(node.id)
                    } label: {
                        Text(node.isConfigured ? "删除配置…" : "移除节点…")
                    }
                    .disabled(state.switchingID != nil || !state.canManageNodes)
                }
            } label: {
                Image(systemName: "ellipsis")
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(.tertiary)
                    .frame(width: 22, height: 34)
                    .contentShape(Rectangle())
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .padding(.trailing, 3)
            .help(node.isCloudManaged ? "公司分配节点选项" : "编辑、导入、导出或删除节点")
        }
    }

    private func companyQuickActionsRow(legacyGroups: [VPNNodeGroup]) -> some View {
        HStack(spacing: 8) {
            if let onImportSingleConfig {
                Button(action: onImportSingleConfig) {
                    HStack(spacing: 4) {
                        Image(systemName: "tray.and.arrow.down")
                            .font(.system(size: 10.5, weight: .medium))
                        Text("导入单节点 (.ygnode/.conf)")
                            .font(.yg(11.5, weight: .medium))
                    }
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 9)
                    .frame(height: 25)
                    .background(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .fill(YGGlassTokens.subbarBackground)
                            .overlay(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .strokeBorder(YGGlassTokens.hairline, lineWidth: 0.75)
                            )
                    )
                }
                .buttonStyle(.plain)
                .disabled(!state.canManageNodes)
            }

            if onSaveNode != nil {
                Button {
                    model.nodeEditor = YGNodeEdit(node: nil)
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "plus")
                            .font(.system(size: 10.5, weight: .semibold))
                        Text("手动新增节点")
                            .font(.yg(11.5, weight: .medium))
                    }
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 9)
                    .frame(height: 25)
                    .background(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .fill(YGGlassTokens.subbarBackground)
                            .overlay(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .strokeBorder(YGGlassTokens.hairline, lineWidth: 0.75)
                            )
                    )
                }
                .buttonStyle(.plain)
                .disabled(!state.canManageNodes)
            }

            if !legacyGroups.isEmpty, let onDeleteNodeGroup {
                Menu {
                    ForEach(legacyGroups) { grp in
                        if let name = grp.groupName {
                            Button(role: .destructive) {
                                onDeleteNodeGroup(name)
                            } label: {
                                Text("删除历史导入分组「\(name)」（\(grp.nodes.count) 个）")
                            }
                        }
                    }
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "trash")
                            .font(.system(size: 10.5, weight: .medium))
                        Text("清理历史导入分组")
                            .font(.yg(11.5))
                    }
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 8)
                    .frame(height: 25)
                    .background(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .fill(YGGlassTokens.subbarBackground)
                            .overlay(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .strokeBorder(YGGlassTokens.hairline, lineWidth: 0.75)
                            )
                    )
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .disabled(state.switchingID != nil || !state.canManageNodes)
            }

            Spacer(minLength: 0)
        }
        .padding(.horizontal, 2)
    }

    private func sortedCompanyNodes(_ nodes: [VPNNodeOption]) -> [VPNNodeOption] {
        guard state.proxySortMode == "latency" else { return nodes }
        return nodes.enumerated().sorted { lhs, rhs in
            let lms = companyNodeLatencyValue(lhs.element)
            let rms = companyNodeLatencyValue(rhs.element)
            switch (lms, rms) {
            case let (a?, b?):
                if a != b { return a < b }
                return lhs.offset < rhs.offset
            case (_?, nil):
                return true
            case (nil, _?):
                return false
            case (nil, nil):
                return lhs.offset < rhs.offset
            }
        }.map(\.element)
    }

    private func companyNodeLatencyValue(_ node: VPNNodeOption) -> Double? {
        if node.isMaintenance || !node.isConfigured { return nil }
        if state.isLive(node) {
            return model.telemetry.latestLatencyReading ?? state.latencySamples.last ?? state.latencyMS
        }
        return node.lineReading?.milliseconds
    }

    // MARK: - Clash Subscription Proxy Groups Mode

    @ViewBuilder
    private var subscriptionGroupsContent: some View {
        if let parsed = state.activeSubscriptionParsed {
            let indexedGroups = parsed.proxyGroups.map { group in
                (group: group, category: parsed.groupCategories[group.name] ?? .other)
            }
            let countsByCategory: [YGProxyGroupCategory: Int] = {
                var counts: [YGProxyGroupCategory: Int] = [.all: indexedGroups.count]
                for item in indexedGroups {
                    counts[item.category, default: 0] += 1
                }
                return counts
            }()
            let availableCategories = YGProxyGroupCategory.allCases.filter { cat in
                cat == .all || (countsByCategory[cat] ?? 0) > 0
            }
            let effectiveCategory: YGProxyGroupCategory = {
                if state.proxyCategoryFilter == .all || (countsByCategory[state.proxyCategoryFilter] ?? 0) > 0 {
                    return state.proxyCategoryFilter
                }
                return .all
            }()

            let trimmedGlobal = globalQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            let filteredGroups = indexedGroups.filter { item in
                if effectiveCategory != .all && item.category != effectiveCategory {
                    return false
                }
                guard !trimmedGlobal.isEmpty else { return true }
                if item.group.name.localizedStandardContains(trimmedGlobal) {
                    return true
                }
                let members = state.proxyMembers(for: item.group)
                return members.contains { $0.localizedStandardContains(trimmedGlobal) }
            }

            categoryCapsuleBar(
                categories: availableCategories,
                counts: countsByCategory,
                activeCategory: effectiveCategory
            )

            if filteredGroups.isEmpty {
                emptyStateCard(
                    icon: "square.grid.2x2",
                    title: trimmedGlobal.isEmpty ? "当前分类下暂无代理组" : "没有匹配的代理组或节点",
                    subtitle: trimmedGlobal.isEmpty ? "请切换其他业务分类查看" : "试试更换关键词或清空搜索"
                )
                Spacer(minLength: 0)
            } else {
                ScrollViewReader { scrollProxy in
                    ScrollView(.vertical, showsIndicators: true) {
                        LazyVStack(alignment: .leading, spacing: 10) {
                            ForEach(filteredGroups, id: \.group.id) { item in
                                subscriptionGroupCard(
                                    group: item.group,
                                    category: item.category,
                                    parsed: parsed,
                                    scrollProxy: scrollProxy
                                )
                            }
                        }
                        .padding(.bottom, 8)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
                }
            }
        } else if let err = state.subscriptionError, !err.isEmpty {
            VStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle")
                    .font(.system(size: 18, weight: .medium))
                    .foregroundStyle(YGPalette.destructive)
                Text("无法载入订阅代理组")
                    .font(.yg(13, weight: .semibold))
                Text(err)
                    .font(.yg(11.5))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                HStack(spacing: 8) {
                    if let onRetryLoadSubscription {
                        Button("重试载入", action: onRetryLoadSubscription)
                            .buttonStyle(YGProminentButtonStyle(compact: true))
                    }
                    if let onOpenSubscriptions {
                        Button("前往订阅页", action: onOpenSubscriptions)
                            .buttonStyle(.plain)
                            .font(.yg(11.5, weight: .medium))
                            .foregroundStyle(ygTheme.accentInk)
                    }
                }
                .padding(.top, 2)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 20)
            .frame(maxWidth: .infinity)
            .modifier(YGCard(radius: 12))
            Spacer(minLength: 0)
        } else {
            emptyStateCard(
                icon: "square.stack.3d.up",
                title: "正在载入订阅代理组…",
                subtitle: "如果订阅内容无效或文件丢失，请在「订阅」页重新刷新或导入"
            )
            Spacer(minLength: 0)
        }
    }

    private func categoryCapsuleBar(
        categories: [YGProxyGroupCategory],
        counts: [YGProxyGroupCategory: Int],
        activeCategory: YGProxyGroupCategory
    ) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(categories) { category in
                    let selected = activeCategory == category
                    let count = counts[category] ?? 0
                    Button {
                        onSetCategoryFilter?(category)
                    } label: {
                        HStack(spacing: 4) {
                            Image(systemName: categoryIcon(for: category))
                                .font(.system(size: 10.5, weight: .medium))
                            Text(category.title)
                                .font(.yg(11.5, weight: selected ? .semibold : .regular))
                            Text("\(count)")
                                .font(.yg(10, weight: .semibold))
                                .monospacedDigit()
                                .foregroundStyle(selected ? selectedInk.opacity(0.85) : .secondary)
                                .padding(.horizontal, 4.5)
                                .padding(.vertical, 0.5)
                                .background(
                                    Capsule().fill(selected ? ygTheme.accent.opacity(0.16) : YGGlassTokens.wellBackground)
                                )
                        }
                        .foregroundStyle(selected ? selectedInk : Color.primary)
                        .padding(.horizontal, 9)
                        .frame(height: 26)
                        .background(
                            Capsule()
                                .fill(selected ? ygTheme.accent.opacity(0.14) : YGGlassTokens.cardBackground)
                                .overlay(
                                    Capsule().strokeBorder(
                                        selected ? ygTheme.accent.opacity(0.45) : YGGlassTokens.hairline,
                                        lineWidth: selected ? 1.0 : 0.75
                                    )
                                )
                        )
                        .contentShape(Capsule())
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(selected ? .isSelected : [])
                }
            }
            .padding(.horizontal, 1)
            .padding(.vertical, 1)
        }
    }

    private func subscriptionGroupCard(
        group: YGYAMLProxyGroup,
        category: YGProxyGroupCategory,
        parsed: YGYAMLSubscriptionParseResult,
        scrollProxy: ScrollViewProxy
    ) -> some View {
        let allMembers = state.proxyMembers(for: group)
        let current = state.currentSelection(for: group)
        let localQuery = (groupQueries[group.name] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let globalTerm = globalQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        let groupNameMatchedGlobal = !globalTerm.isEmpty && group.name.localizedStandardContains(globalTerm)

        let filteredMembers: [String] = {
            var list = allMembers
            if !globalTerm.isEmpty && !groupNameMatchedGlobal {
                list = list.filter { $0.localizedStandardContains(globalTerm) }
            }
            if !localQuery.isEmpty {
                list = list.filter { $0.localizedStandardContains(localQuery) }
            }
            if state.proxySortMode == "latency" {
                list = list.enumerated().sorted { lhs, rhs in
                    let lms = effectiveLatencyMS(for: lhs.element, in: group.name, parsed: parsed)
                    let rms = effectiveLatencyMS(for: rhs.element, in: group.name, parsed: parsed)
                    switch (lms, rms) {
                    case let (a?, b?):
                        if a != b { return a < b }
                        return lhs.offset < rhs.offset
                    case (_?, nil):
                        return true
                    case (nil, _?):
                        return false
                    case (nil, nil):
                        return lhs.offset < rhs.offset
                    }
                }.map(\.element)
            }
            return list
        }()

        let isCollapsed = state.collapsedProxyGroups.contains(group.name) && globalTerm.isEmpty && localQuery.isEmpty
        let isSelectable = group.type.lowercased() == "select"
        let isMeasuringGroup = state.measuringProxyGroups.contains(group.name)
        let columns = [GridItem(.adaptive(minimum: 185, maximum: 240), spacing: 8)]

        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                Button {
                    withAnimation(YGMotion.layout(reduced: reduceMotion)) {
                        onToggleGroupCollapsed?(group.name)
                    }
                } label: {
                    HStack(spacing: 8) {
                        ZStack {
                            RoundedRectangle(cornerRadius: 7, style: .continuous)
                                .fill(categoryTint(for: category).opacity(0.13))
                                .frame(width: 26, height: 26)
                            Image(systemName: categoryIcon(for: category))
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(categoryTint(for: category))
                        }

                        VStack(alignment: .leading, spacing: 1.5) {
                            HStack(spacing: 5) {
                                Text(group.name)
                                    .font(.yg(13, weight: .semibold))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                    .truncationMode(.tail)
                                Text("\(allMembers.count)")
                                    .font(.yg(10, weight: .medium))
                                    .monospacedDigit()
                                    .foregroundStyle(.tertiary)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1)
                                    .background(Capsule().fill(YGGlassTokens.wellBackground))
                            }
                            Text("\(displayGroupType(group.type)) · \(current ?? "—")")
                                .font(.yg(11))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                        }
                        Spacer(minLength: 4)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                HStack(spacing: 2) {
                    groupActionButton(
                        symbol: "magnifyingglass",
                        active: groupSearchVisible.contains(group.name),
                        help: "在组内搜索节点"
                    ) {
                        if groupSearchVisible.contains(group.name) {
                            groupSearchVisible.remove(group.name)
                            groupQueries[group.name] = ""
                        } else {
                            if isCollapsed { onToggleGroupCollapsed?(group.name) }
                            groupSearchVisible.insert(group.name)
                        }
                    }

                    groupActionButton(
                        symbol: "scope",
                        active: false,
                        disabled: current == nil,
                        help: "定位当前选中节点"
                    ) {
                        guard let current else { return }
                        let targetID = "sub-proxy::\(group.name)::\(current)"
                        if isCollapsed { onToggleGroupCollapsed?(group.name) }
                        DispatchQueue.main.async {
                            withAnimation(reduceMotion ? nil : .easeInOut(duration: 0.22)) {
                                scrollProxy.scrollTo(targetID, anchor: .center)
                            }
                            highlightedAnchorID = targetID
                            highlightTick += 1
                        }
                    }

                    groupActionButton(
                        symbol: "bolt.horizontal",
                        spinning: isMeasuringGroup,
                        disabled: isMeasuringGroup || allMembers.isEmpty,
                        help: state.isConnected ? "整组测速" : "连接后即可测速"
                    ) {
                        onMeasureProxyGroup?(group.name, allMembers)
                    }

                    groupActionButton(
                        symbol: "chevron.right",
                        active: false,
                        rotation: .degrees(isCollapsed ? 0 : 90),
                        help: isCollapsed ? "展开分组" : "折叠分组"
                    ) {
                        withAnimation(YGMotion.layout(reduced: reduceMotion)) {
                            onToggleGroupCollapsed?(group.name)
                        }
                    }
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)

            if groupSearchVisible.contains(group.name) && !isCollapsed {
                YGSearchField(text: Binding(
                    get: { groupQueries[group.name] ?? "" },
                    set: { groupQueries[group.name] = $0 }
                ), placeholder: "筛选「\(group.name)」内节点…")
                .frame(height: 24)
                .padding(.horizontal, 12)
                .padding(.bottom, 8)
            }

            if !isCollapsed {
                Rectangle()
                    .fill(YGGlassTokens.hairline)
                    .frame(height: 1)
                    .padding(.horizontal, 12)

                if filteredMembers.isEmpty {
                    Text("没有匹配的节点")
                        .font(.yg(11.5))
                        .foregroundStyle(.secondary)
                        .padding(12)
                } else {
                    LazyVGrid(columns: columns, spacing: 8) {
                        ForEach(filteredMembers, id: \.self) { member in
                            let anchorID = "sub-proxy::\(group.name)::\(member)"
                            let protocolLabel = parsed.proxyTypeByName[member].map(YGYAMLImporter.protocolDisplayName)
                            subscriptionProxyCard(
                                groupName: group.name,
                                member: member,
                                isSelected: current == member,
                                isSelectable: isSelectable,
                                protocolLabel: protocolLabel,
                                isNestedGroup: parsed.proxyGroupNames.contains(member),
                                highlighted: highlightedAnchorID == anchorID
                            )
                            .id(anchorID)
                        }
                    }
                    .padding(12)
                }
            }
        }
        .modifier(YGCard(radius: 12))
    }

    private func effectiveLatencyMS(
        for member: String,
        in groupName: String,
        parsed: YGYAMLSubscriptionParseResult
    ) -> Int? {
        if parsed.proxyGroupNames.contains(member) {
            return state.resolveNestedTarget(for: member).delay?.milliseconds
                ?? state.delay(for: member, in: groupName)?.milliseconds
        }
        return state.delay(for: member, in: groupName)?.milliseconds
    }

    private func subscriptionProxyCard(
        groupName: String,
        member: String,
        isSelected: Bool,
        isSelectable: Bool,
        protocolLabel: String?,
        isNestedGroup: Bool,
        highlighted: Bool
    ) -> some View {
        let isBuiltin = VPNPanelState.isBuiltinAction(member)
        let upper = member.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let nestedResolution = isNestedGroup ? state.resolveNestedTarget(for: member) : nil
        let effectiveDelay: YGProxyDelay? = {
            if isBuiltin { return nil }
            if isNestedGroup {
                return nestedResolution?.delay ?? state.delay(for: member, in: groupName)
            }
            return state.delay(for: member, in: groupName)
        }()
        let measuring = !isBuiltin && (
            state.measuringProxies.contains(member)
                || (nestedResolution?.leafName.map { state.measuringProxies.contains($0) } == true)
        )
        let regionCode = (isBuiltin || isNestedGroup)
            ? nil
            : YGRegion.infer(alias: member, serverLabel: "", id: "")
        let subtitle: String = {
            switch upper {
            case "DIRECT": return "直连"
            case "REJECT": return "拦截"
            case "REJECT-DROP": return "丢弃"
            case "PASS", "PASS-RULE", "COMPATIBLE": return "放行"
            default: break
            }
            if isNestedGroup {
                if let leaf = nestedResolution?.leafName, !leaf.isEmpty {
                    return "→ \(leaf)"
                }
                return "代理组"
            }
            return protocolLabel ?? "节点"
        }()
        let delayHelpSuffix: String = {
            guard let effectiveDelay else { return "" }
            switch effectiveDelay {
            case .ms(let ms): return " · \(ms) ms"
            case .timeout: return " · 超时"
            }
        }()
        let helpText: String = {
            if isNestedGroup, let leaf = nestedResolution?.leafName, !leaf.isEmpty {
                let targetText = "\(member) → \(leaf)\(delayHelpSuffix)"
                return isSelectable ? targetText : "\(targetText)（自动选择组）"
            }
            if isBuiltin {
                return member
            }
            return isSelectable ? "\(member)\(delayHelpSuffix)" : "\(member)\(delayHelpSuffix)（自动选择组，点击测速）"
        }()

        return Button {
            if isSelectable {
                onSelectProxyInGroup?(groupName, member)
            } else if !isBuiltin {
                onMeasureSingleProxy?(member)
            }
        } label: {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 5) {
                    proxyLeadIcon(member: member, regionCode: regionCode, isNestedGroup: isNestedGroup)
                    Text(member)
                        .font(.yg(13, weight: isSelected ? .semibold : .medium))
                        .foregroundStyle(isSelected ? selectedInk : Color.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer(minLength: 2)
                    if isSelected {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 10.5))
                            .foregroundStyle(selectedInk)
                    }
                }

                HStack(spacing: 4) {
                    Text(subtitle)
                        .font(.yg(11))
                        .foregroundStyle(.tertiary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 4)
                    if isBuiltin {
                        Text("—")
                            .font(.yg(11.5))
                            .foregroundStyle(.tertiary)
                    } else if measuring {
                        Text("测速中…")
                            .font(.yg(11))
                            .foregroundStyle(.secondary)
                    } else if let effectiveDelay {
                        switch effectiveDelay {
                        case .ms(let ms):
                            Text("\(ms) ms")
                                .font(.ygMono(11.5, weight: .semibold))
                                .monospacedDigit()
                                .foregroundStyle(YGPalette.latency(Double(ms)))
                                .fixedSize()
                        case .timeout:
                            Text(isNestedGroup && nestedResolution?.leafName == nil ? "→ 超时" : "超时")
                                .font(.yg(11.5, weight: .semibold))
                                .foregroundStyle(YGPalette.latency(nil, timedOut: true))
                                .fixedSize()
                        }
                    } else {
                        Text("—")
                            .font(.yg(11.5))
                            .foregroundStyle(.tertiary)
                    }
                }
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 7)
            .frame(maxWidth: .infinity, alignment: .leading)
            .modifier(YGInsetProxyTileSurface(selected: isSelected, highlighted: highlighted, enabled: isSelectable || !isBuiltin))
            .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
        }
        .buttonStyle(YGSelectableCardButtonStyle(scale: 0.985))
        .contextMenu {
            if isSelectable {
                Button("切换至此项") {
                    onSelectProxyInGroup?(groupName, member)
                }
            }
            if !isBuiltin {
                Button("测速") {
                    if isNestedGroup, let leaf = nestedResolution?.leafName, !VPNPanelState.isBuiltinAction(leaf) {
                        onMeasureSingleProxy?(leaf)
                    } else {
                        onMeasureSingleProxy?(member)
                    }
                }
                .disabled(!state.isConnected)
            }
        }
        .help(helpText)
    }

    @ViewBuilder
    private func proxyLeadIcon(member: String, regionCode: String?, isNestedGroup: Bool) -> some View {
        let upper = member.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        if upper == "DIRECT" || upper == "PASS" || upper == "PASS-RULE" || upper == "COMPATIBLE" {
            Image(systemName: "arrow.turn.up.right")
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundStyle(YGPalette.connected)
                .frame(width: 15, height: 11)
        } else if upper == "REJECT" || upper == "REJECT-DROP" {
            Image(systemName: "hand.raised")
                .font(.system(size: 10.5, weight: .semibold))
                .foregroundStyle(YGPalette.destructive)
                .frame(width: 15, height: 11)
        } else if isNestedGroup {
            Image(systemName: "square.stack.3d.up")
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(ygTheme.accentInk)
                .frame(width: 15, height: 11)
        } else if let regionCode {
            YGRegionFlag(regionCode: regionCode, compact: true)
                .frame(width: 15, height: 10.5)
        } else {
            Image(systemName: "network")
                .font(.system(size: 10.5, weight: .medium))
                .foregroundStyle(.secondary)
                .frame(width: 15, height: 11)
        }
    }

    // MARK: - Helpers

    private func groupActionButton(
        symbol: String,
        active: Bool = false,
        spinning: Bool = false,
        disabled: Bool = false,
        rotation: Angle = .zero,
        help: String,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            Group {
                if spinning && !reduceMotion {
                    ProgressView()
                        .controlSize(.mini)
                        .scaleEffect(0.72)
                } else {
                    Image(systemName: symbol)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(active ? selectedInk : Color.secondary)
                        .rotationEffect(rotation)
                        .animation(YGMotion.indicator(reduced: reduceMotion), value: rotation)
                }
            }
            .frame(width: 24, height: 24)
            .contentShape(Circle())
        }
        .buttonStyle(YGCapsuleButtonStyle(circular: true))
        .disabled(disabled)
        .help(help)
        .accessibilityLabel(help)
    }

    private func emptyStateCard(icon: String, title: String, subtitle: String) -> some View {
        VStack(spacing: 6) {
            Image(systemName: icon)
                .font(.system(size: 18, weight: .medium))
                .foregroundStyle(.secondary)
            Text(title)
                .font(.yg(13, weight: .semibold))
            Text(subtitle)
                .font(.yg(11.5))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 20)
        .frame(maxWidth: .infinity)
        .modifier(YGCard(radius: 12))
    }

    private var latencyLegendBar: some View {
        HStack(spacing: 8) {
            Text(state.isCompanyAssignedActive
                 ? "当前节点为隧道往返延迟，其他节点为本机 Ping"
                 : (state.isConnected ? "点击 select 分组节点立即热切，自动分组由内核实时优选" : "连接后可进行整组测速与实时热切，未连接时的选择会自动保存"))
                .font(.yg(11))
                .foregroundStyle(.tertiary)
                .lineLimit(1)
            Spacer(minLength: 4)
            HStack(spacing: 10) {
                legendDot("≤1000", YGPalette.latency(500))
                legendDot("1001–2000", YGPalette.latency(1500))
                legendDot(">2000", YGPalette.latency(2500))
                legendDot("超时", YGPalette.latency(nil, timedOut: true))
            }
            .font(.yg(11))
            .monospacedDigit()
            .foregroundStyle(.secondary)
        }
    }

    private func legendDot(_ title: String, _ color: Color) -> some View {
        HStack(spacing: 4) {
            Circle().fill(color).frame(width: 6, height: 6)
            Text(title)
        }
    }

    private func displayGroupType(_ raw: String) -> String {
        switch raw.lowercased() {
        case "select", "selector": return "Selector"
        case "url-test", "urltest": return "URLTest"
        case "fallback": return "Fallback"
        case "load-balance", "loadbalance": return "LoadBalance"
        case "relay": return "Relay"
        case "smart": return "Smart"
        default: return raw.isEmpty ? "Group" : raw
        }
    }

    private func categoryIcon(for category: YGProxyGroupCategory) -> String {
        switch category {
        case .all: return "square.grid.2x2"
        case .core: return "bolt.shield"
        case .ai: return "sparkles"
        case .streaming: return "play.tv"
        case .social: return "bubble.left.and.bubble.right"
        case .other: return "ellipsis.circle"
        }
    }

    private func categoryTint(for category: YGProxyGroupCategory) -> Color {
        switch category {
        case .all, .core: return ygTheme.accentInk
        case .ai: return YGThemeColor.indigo.accentInk
        case .streaming: return YGThemeColor.rose.accentInk
        case .social: return YGThemeColor.teal.accentInk
        case .other: return .secondary
        }
    }
}

private struct YGInsetProxyTileSurface: ViewModifier {
    let selected: Bool
    let highlighted: Bool
    let enabled: Bool

    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hovering = false

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: 9, style: .continuous)
        let fillColor: Color = {
            if selected {
                return ygTheme.accent.opacity(0.11)
            }
            if hovering && enabled {
                return YGGlassTokens.insetCardHoverBackground
            }
            return YGGlassTokens.insetCardBackground
        }()
        let borderColor: Color = {
            if highlighted { return ygTheme.accent }
            if selected { return ygTheme.accent.opacity(contrast == .increased ? 0.85 : 0.42) }
            if contrast == .increased { return Color.primary.opacity(0.35) }
            return Color.clear
        }()
        let borderWidth: CGFloat = highlighted ? 1.8 : (selected ? 0.9 : (contrast == .increased ? 0.9 : 0))

        content
            .background(shape.fill(fillColor))
            .overlay {
                if borderWidth > 0 {
                    shape.strokeBorder(borderColor, lineWidth: borderWidth)
                        .allowsHitTesting(false)
                }
            }
            .animation(YGMotion.hover(reduced: reduceMotion), value: hovering)
            .animation(YGMotion.indicator(reduced: reduceMotion), value: selected)
            .onHover { hovering = $0 }
    }
}

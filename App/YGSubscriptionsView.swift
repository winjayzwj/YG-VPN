import AppKit
import SwiftUI

@MainActor
struct YGSubscriptionsView: View {
    @ObservedObject var model: VPNPanelModel
    let onSelectSubscription: ((String) -> Void)?
    let onImportRemoteURL: ((String, Bool) async throws -> YGSubscriptionRecord)?
    let onImportLocalYAML: (() async throws -> YGSubscriptionRecord?)?
    let onRefreshSubscription: ((String) async throws -> Void)?
    let onRenameSubscription: ((String, String) throws -> Void)?
    let onDeleteSubscription: ((String) throws -> Void)?
    var onToggleFetchViaProxy: ((String) -> Void)? = nil

    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.ygSelectedInk) private var selectedInk
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var urlInput = ""
    @State private var fetchViaProxy = false
    @State private var importingURL = false
    @State private var importingFile = false
    @State private var feedbackMessage: String?
    @State private var feedbackIsError = false
    @State private var renameTarget: YGSubscriptionRecord?
    @State private var renameText = ""
    @State private var renameError: String?
    @State private var deleteTarget: YGSubscriptionRecord?

    private var state: VPNPanelState { model.state }

    private var hasActiveLocalProxyPort: Bool {
        guard state.isConnected else { return false }
        return (state.mixedPort ?? state.httpPort ?? state.socksPort) != nil
    }

    private static let updatedFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .autoupdatingCurrent
        formatter.dateFormat = "MM-dd HH:mm"
        return formatter
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            importBar

            if let message = feedbackMessage ?? state.subscriptionError {
                let isErr = feedbackMessage != nil ? feedbackIsError : true
                HStack(spacing: 6) {
                    Image(systemName: isErr ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                        .font(.system(size: 11.5))
                        .foregroundStyle(isErr ? YGPalette.destructive : YGPalette.connected)
                    Text(message)
                        .font(.yg(11.5))
                        .foregroundStyle(isErr ? YGPalette.destructive : .secondary)
                        .lineLimit(2)
                    Spacer(minLength: 4)
                    if feedbackMessage != nil {
                        Button {
                            feedbackMessage = nil
                        } label: {
                            Image(systemName: "xmark")
                                .font(.system(size: 9.5, weight: .semibold))
                                .foregroundStyle(.tertiary)
                                .frame(width: 18, height: 18)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(isErr ? YGAuthPalette.redSoft : YGAuthPalette.greenSoft)
                )
            }

            if let notice = state.nodeNotice, !notice.isEmpty {
                Text(notice)
                    .font(.yg(11.5))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 2)
            }

            ScrollView(.vertical, showsIndicators: true) {
                let columns = [GridItem(.adaptive(minimum: 220), spacing: 10)]
                LazyVGrid(columns: columns, alignment: .leading, spacing: 10) {
                    ForEach(state.subscriptions) { record in
                        subscriptionCard(record)
                    }
                }
                .padding(.bottom, 8)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        }
        .sheet(item: $renameTarget) { target in
            renameSheet(for: target)
        }
        .alert("删除订阅？", isPresented: Binding(
            get: { deleteTarget != nil },
            set: { if !$0 { deleteTarget = nil } }
        )) {
            Button("取消", role: .cancel) { deleteTarget = nil }
            Button("删除", role: .destructive) {
                guard let target = deleteTarget else { return }
                deleteTarget = nil
                performDelete(target)
            }
        } message: {
            if let target = deleteTarget {
                let activeHint = target.id == state.activeSubscriptionID && state.shouldDisconnect
                    ? "该订阅正在使用中，删除后将自动断开并回退至「公司分配」。"
                    : "将删除本机保存的订阅文件与代理组选择记录。"
                Text("确定要删除「\(target.name)」吗？\(activeHint)")
            }
        }
    }

    // MARK: - Top Import Bar

    private var importBar: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Image(systemName: "link")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(.secondary)
                    TextField("输入或粘贴 Clash / Mihomo 订阅链接（http / https）", text: $urlInput)
                        .textFieldStyle(.plain)
                        .font(.yg(12.5))
                        .onSubmit {
                            submitRemoteImport()
                        }
                        .disabled(importingURL || importingFile)
                    if !urlInput.isEmpty && !importingURL {
                        Button {
                            urlInput = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.system(size: 11.5))
                                .foregroundStyle(.tertiary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("清空订阅链接")
                    }
                }
                .padding(.horizontal, 9)
                .frame(height: 30)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(YGAuthPalette.inputBackground)
                        .overlay(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .strokeBorder(YGAuthPalette.inputBorder, lineWidth: 0.75)
                        )
                )

                Toggle(isOn: $fetchViaProxy) {
                    Text("走代理")
                        .font(.yg(12))
                        .foregroundStyle(.secondary)
                }
                .toggleStyle(.checkbox)
                .disabled(importingURL || importingFile)
                .help(hasActiveLocalProxyPort
                      ? "通过当前本地代理端口拉取并记住刷新走代理"
                      : "当前未连接本地代理，本次将自动直连拉取，并记住「走代理」供后续刷新使用")

                Button {
                    submitRemoteImport()
                } label: {
                    HStack(spacing: 5) {
                        if importingURL && !reduceMotion {
                            ProgressView()
                                .controlSize(.mini)
                                .scaleEffect(0.75)
                        }
                        Text(importingURL ? "导入中…" : "导入")
                    }
                }
                .buttonStyle(YGProminentButtonStyle(compact: true))
                .disabled(importingURL || importingFile || urlInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || onImportRemoteURL == nil)

                Button {
                    submitLocalImport()
                } label: {
                    HStack(spacing: 5) {
                        if importingFile && !reduceMotion {
                            ProgressView()
                                .controlSize(.mini)
                                .scaleEffect(0.75)
                        } else {
                            Image(systemName: "doc.badge.plus")
                                .font(.system(size: 11.5, weight: .medium))
                        }
                        Text("导入本地 YAML")
                            .font(.yg(12, weight: .medium))
                    }
                    .foregroundStyle(.primary)
                    .padding(.horizontal, 10)
                    .frame(height: 24)
                    .background(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .fill(YGGlassTokens.subbarBackground)
                            .overlay(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .strokeBorder(YGGlassTokens.hairline, lineWidth: 0.75)
                            )
                    )
                }
                .buttonStyle(.plain)
                .disabled(importingURL || importingFile || onImportLocalYAML == nil)
                .help("从本机选择 .yaml / .yml 订阅配置文件")
            }

            if fetchViaProxy && !hasActiveLocalProxyPort {
                Text("当前未连接本地代理，本次将自动直连拉取，并记住「走代理」供后续连接后刷新使用。")
                    .font(.yg(11))
                    .foregroundStyle(YGAuthPalette.amber)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .modifier(YGCard(radius: 12))
    }

    // MARK: - Subscription Card

    private func subscriptionCard(_ record: YGSubscriptionRecord) -> some View {
        let isActive = record.id == state.activeSubscriptionID
        let isSwitching = state.switchingSubscriptionID == record.id
        let isRefreshing: Bool = {
            if record.source.isCompanyManaged {
                return state.account.isSyncing || state.refreshingSubscriptionIDs.contains(record.id)
            }
            return state.refreshingSubscriptionIDs.contains(record.id)
        }()
        let canRefresh: Bool = {
            if record.source.isCompanyManaged {
                return state.account.hasSession && !isRefreshing && onRefreshSubscription != nil
            }
            return record.source == .localURL && !isRefreshing && onRefreshSubscription != nil
        }()

        let hasRefreshBtn = record.source.isCompanyManaged || record.source == .localURL
        let hasMoreMenu = record.source.isDeletable
        let trailingControlsWidth: CGFloat = (hasRefreshBtn ? 28 : 0) + (hasMoreMenu ? 28 : 0)

        return ZStack(alignment: .topTrailing) {
            Button {
                guard !isActive, state.switchingSubscriptionID == nil else { return }
                onSelectSubscription?(record.id)
            } label: {
                VStack(alignment: .leading, spacing: 8) {
                    HStack(alignment: .center, spacing: 6) {
                        Image(systemName: iconName(for: record.source))
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(isActive ? ygTheme.accentInk : iconColor(for: record.source))
                            .frame(width: 18)

                        Text(record.name)
                            .font(.yg(13.5, weight: .semibold))
                            .foregroundStyle(isActive ? selectedInk : Color.primary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                            .help(record.name)

                        sourceBadge(for: record.source)

                        Spacer(minLength: 4)

                        if isSwitching {
                            HStack(spacing: 4) {
                                if !reduceMotion {
                                    ProgressView().controlSize(.mini).scaleEffect(0.72)
                                }
                                Text("切换中")
                                    .font(.yg(10.5, weight: .medium))
                                    .foregroundStyle(.secondary)
                            }
                            .fixedSize()
                        } else if isActive {
                            HStack(spacing: 3) {
                                Image(systemName: "checkmark.circle.fill")
                                    .font(.system(size: 11))
                                Text("使用中")
                                    .font(.yg(10.5, weight: .semibold))
                            }
                            .foregroundStyle(ygTheme.accentInk)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(ygTheme.accent.opacity(0.14)))
                            .fixedSize()
                        }
                    }
                    .padding(.trailing, trailingControlsWidth)
                    .frame(height: 24)

                    HStack(spacing: 6) {
                        if record.isCompanyAssigned {
                            let onlineCount = state.nodes.filter { $0.isConfigured && !$0.isMaintenance }.count
                            statChip(icon: "server.rack", text: "\(record.proxyCount) 节点")
                            if onlineCount != record.proxyCount {
                                statChip(icon: "checkmark.circle", text: "\(onlineCount) 可用")
                            }
                        } else {
                            statChip(icon: "server.rack", text: "\(record.proxyCount) 节点")
                            statChip(icon: "square.grid.2x2", text: "\(record.groupCount) 组")
                            if record.ruleCount > 0 {
                                statChip(icon: "arrow.triangle.branch", text: "\(record.ruleCount) 规则")
                            }
                        }
                        Spacer(minLength: 4)
                        if record.updatedAt > Date(timeIntervalSince1970: 1) {
                            Text(Self.updatedFormatter.string(from: record.updatedAt))
                                .font(.yg(10.5))
                                .monospacedDigit()
                                .foregroundStyle(.tertiary)
                                .lineLimit(1)
                                .fixedSize()
                        } else if record.isCompanyAssigned, let lastSync = state.account.lastSyncedAt {
                            Text(Self.updatedFormatter.string(from: lastSync))
                                .font(.yg(10.5))
                                .monospacedDigit()
                                .foregroundStyle(.tertiary)
                                .lineLimit(1)
                                .fixedSize()
                        }
                    }
                    .frame(height: 16)

                    Group {
                        if let usage = record.usage {
                            usageProgressView(usage)
                        } else if record.isCompanyAssigned && !state.account.hasSession {
                            Text("未登录公司账号，可直接使用本地节点或导入订阅")
                                .font(.yg(11))
                                .foregroundStyle(.tertiary)
                                .lineLimit(1)
                        } else if let host = record.sourceURL.flatMap({ URL(string: $0)?.host }) {
                            Text(host)
                                .font(.yg(11))
                                .foregroundStyle(.tertiary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        } else {
                            Color.clear
                        }
                    }
                    .frame(maxWidth: .infinity, minHeight: 24, maxHeight: 24, alignment: .bottomLeading)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 11)
                .frame(maxWidth: .infinity, minHeight: 102, maxHeight: 102, alignment: .topLeading)
                .modifier(YGCard(radius: 12, selected: isActive))
                .contentShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            }
            .buttonStyle(YGSelectableCardButtonStyle(scale: 0.985))
            .accessibilityAddTraits(isActive ? .isSelected : [])

            if hasRefreshBtn || hasMoreMenu {
                HStack(spacing: 2) {
                    if hasRefreshBtn {
                        Button {
                            performRefresh(record)
                        } label: {
                            Group {
                                if isRefreshing && !reduceMotion {
                                    ProgressView()
                                        .controlSize(.mini)
                                        .scaleEffect(0.72)
                                } else {
                                    Image(systemName: "arrow.clockwise")
                                        .font(.system(size: 11, weight: .medium))
                                }
                            }
                            .foregroundStyle(canRefresh ? Color.secondary : Color.secondary.opacity(0.4))
                            .frame(width: 24, height: 24)
                            .contentShape(Circle())
                        }
                        .buttonStyle(YGCapsuleButtonStyle(circular: true))
                        .disabled(!canRefresh)
                        .help(record.source.isCompanyManaged ? "从云端刷新公司分配与导入订阅" : "重新拉取远程订阅")
                        .accessibilityLabel("刷新 \(record.name)")
                    }

                    if hasMoreMenu {
                        Menu {
                            Button("重命名…") {
                                renameText = record.name
                                renameError = nil
                                renameTarget = record
                            }
                            if let url = record.sourceURL, !url.isEmpty {
                                Button("复制订阅链接") {
                                    let board = NSPasteboard.general
                                    board.clearContents()
                                    board.setString(url, forType: .string)
                                    feedbackIsError = false
                                    feedbackMessage = "已复制「\(record.name)」的订阅链接"
                                }
                            }
                            if record.source == .localURL, let onToggleFetchViaProxy {
                                Button {
                                    onToggleFetchViaProxy(record.id)
                                    feedbackIsError = false
                                    feedbackMessage = record.fetchViaProxy
                                        ? "「\(record.name)」已设为刷新时直连拉取"
                                        : "「\(record.name)」已设为刷新时走代理拉取"
                                } label: {
                                    if record.fetchViaProxy {
                                        Label("刷新时走代理", systemImage: "checkmark")
                                    } else {
                                        Text("刷新时走代理")
                                    }
                                }
                            }
                            Divider()
                            Button("删除订阅…", role: .destructive) {
                                deleteTarget = record
                            }
                            .disabled(state.switchingSubscriptionID != nil)
                        } label: {
                            Image(systemName: "ellipsis")
                                .font(.system(size: 11.5, weight: .semibold))
                                .foregroundStyle(.secondary)
                                .frame(width: 24, height: 24)
                                .contentShape(Circle())
                        }
                        .menuStyle(.borderlessButton)
                        .menuIndicator(.hidden)
                        .fixedSize()
                        .help("更多操作")
                        .accessibilityLabel("\(record.name) 的更多操作")
                    }
                }
                .padding(.top, 11)
                .padding(.trailing, 10)
            }
        }
        .accessibilityElement(children: .contain)
    }

    @ViewBuilder
    private func sourceBadge(for source: YGSubscriptionSource) -> some View {
        let config: (text: String, fg: Color, bg: Color) = {
            switch source {
            case .companyAssigned:
                return ("公司分配", ygTheme.accentInk, ygTheme.accent.opacity(0.13))
            case .companyImported:
                return ("公司导入", YGAuthPalette.amber, YGAuthPalette.amberSoft)
            case .localURL:
                return ("远程", .secondary, YGGlassTokens.wellBackground)
            case .localFile:
                return ("本地", .secondary, YGGlassTokens.wellBackground)
            }
        }()
        Text(config.text)
            .font(.yg(10, weight: .semibold))
            .foregroundStyle(config.fg)
            .padding(.horizontal, 6)
            .padding(.vertical, 1.5)
            .background(Capsule().fill(config.bg))
            .fixedSize()
    }

    private func statChip(icon: String, text: String) -> some View {
        HStack(spacing: 3.5) {
            Image(systemName: icon)
                .font(.system(size: 10, weight: .medium))
                .foregroundStyle(.tertiary)
            Text(text)
                .font(.yg(11.5))
                .monospacedDigit()
                .foregroundStyle(.secondary)
        }
        .lineLimit(1)
    }

    private func usageProgressView(_ usage: YGSubscriptionUsage) -> some View {
        let barColor: Color = {
            if usage.isExpired || usage.usageFraction >= 1.0 { return YGPalette.destructive }
            if usage.usageFraction >= 0.8 { return YGAuthPalette.amber }
            return ygTheme.accent
        }()
        return VStack(alignment: .leading, spacing: 4) {
            if usage.hasQuota {
                GeometryReader { geo in
                    Capsule()
                        .fill(YGGlassTokens.wellBackground)
                        .overlay(alignment: .leading) {
                            Capsule()
                                .fill(
                                    (usage.isExpired || usage.usageFraction >= 1.0 || usage.usageFraction >= 0.8)
                                        ? AnyShapeStyle(barColor)
                                        : AnyShapeStyle(ygTheme.barGradient)
                                )
                                .frame(width: max(usage.usedBytes > 0 ? 4 : 0, geo.size.width * usage.usageFraction))
                        }
                }
                .frame(height: 5)
            }

            HStack(spacing: 6) {
                let summary = usage.formattedUsageSummary
                if !summary.isEmpty {
                    Text(summary)
                        .font(.yg(10.5))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
                Spacer(minLength: 4)
                if let expireText = usage.formattedExpireDate {
                    Text(usage.isExpired ? "已过期（\(expireText)）" : "到期 \(expireText)")
                        .font(.yg(10.5, weight: usage.isExpired ? .semibold : .regular))
                        .monospacedDigit()
                        .foregroundStyle(usage.isExpired ? AnyShapeStyle(YGPalette.destructive) : AnyShapeStyle(.tertiary))
                }
            }
        }
    }

    private func iconName(for source: YGSubscriptionSource) -> String {
        switch source {
        case .companyAssigned: return "building.2"
        case .companyImported: return "building.2.crop.circle"
        case .localURL: return "cloud"
        case .localFile: return "doc.text"
        }
    }

    private func iconColor(for source: YGSubscriptionSource) -> Color {
        switch source {
        case .companyAssigned: return ygTheme.accent
        case .companyImported: return YGAuthPalette.amber
        case .localURL, .localFile: return .secondary
        }
    }

    // MARK: - Rename Sheet

    private func renameSheet(for target: YGSubscriptionRecord) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("重命名订阅")
                .font(.yg(16, weight: .semibold))
            TextField("输入新名称", text: $renameText)
                .font(.yg(12.5))
                .textFieldStyle(.roundedBorder)
                .onSubmit {
                    confirmRename(target)
                }
            if let renameError {
                Text(renameError)
                    .font(.yg(11.5))
                    .foregroundStyle(YGPalette.destructive)
            }
            HStack {
                Spacer()
                Button("取消") {
                    renameTarget = nil
                }
                .keyboardShortcut(.cancelAction)
                Button("保存") {
                    confirmRename(target)
                }
                .buttonStyle(YGProminentButtonStyle())
                .keyboardShortcut(.defaultAction)
                .disabled(renameText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
        }
        .padding(20)
        .frame(width: 340)
        .modifier(YGSheetSurface())
    }

    // MARK: - Actions

    private func submitRemoteImport() {
        let trimmed = urlInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !importingURL, let onImportRemoteURL else { return }
        importingURL = true
        feedbackMessage = nil
        let preferProxy = fetchViaProxy
        let usedDirectFallback = preferProxy && !hasActiveLocalProxyPort
        Task { @MainActor in
            defer { importingURL = false }
            do {
                let record = try await onImportRemoteURL(trimmed, preferProxy)
                urlInput = ""
                feedbackIsError = false
                let proxyNote = usedDirectFallback ? "（本次直连拉取，已记住刷新走代理）" : ""
                feedbackMessage = "已导入「\(record.name)」（\(record.proxyCount) 个节点 · \(record.groupCount) 个代理组）\(proxyNote)"
            } catch {
                feedbackIsError = true
                feedbackMessage = error.localizedDescription
            }
        }
    }

    private func submitLocalImport() {
        guard !importingFile, let onImportLocalYAML else { return }
        importingFile = true
        feedbackMessage = nil
        Task { @MainActor in
            defer { importingFile = false }
            do {
                if let record = try await onImportLocalYAML() {
                    feedbackIsError = false
                    feedbackMessage = "已导入「\(record.name)」（\(record.proxyCount) 个节点 · \(record.groupCount) 个代理组）"
                }
            } catch is CancellationError {
                // User cancelled panel.
            } catch {
                feedbackIsError = true
                feedbackMessage = error.localizedDescription
            }
        }
    }

    private func performRefresh(_ record: YGSubscriptionRecord) {
        guard let onRefreshSubscription else { return }
        feedbackMessage = nil
        Task { @MainActor in
            do {
                try await onRefreshSubscription(record.id)
                feedbackIsError = false
                feedbackMessage = record.source.isCompanyManaged
                    ? "已同步云端节点与公司订阅"
                    : "已刷新订阅「\(record.name)」"
            } catch {
                feedbackIsError = true
                feedbackMessage = error.localizedDescription
            }
        }
    }

    private func confirmRename(_ target: YGSubscriptionRecord) {
        guard let onRenameSubscription else { return }
        do {
            try onRenameSubscription(target.id, renameText)
            renameTarget = nil
            feedbackIsError = false
            feedbackMessage = "已重命名为「\(renameText.trimmingCharacters(in: .whitespacesAndNewlines))」"
        } catch {
            renameError = error.localizedDescription
        }
    }

    private func performDelete(_ target: YGSubscriptionRecord) {
        guard state.switchingSubscriptionID == nil else {
            feedbackIsError = true
            feedbackMessage = "正在切换订阅，请稍后再删除。"
            return
        }
        guard let onDeleteSubscription else { return }
        do {
            try onDeleteSubscription(target.id)
            feedbackIsError = false
            feedbackMessage = "已删除订阅「\(target.name)」"
        } catch {
            feedbackIsError = true
            feedbackMessage = error.localizedDescription
        }
    }
}

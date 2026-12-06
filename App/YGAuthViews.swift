import AppKit
import SwiftUI

// MARK: - Shared Auth Palette & Badges

enum YGAuthPalette {
    static let amber = YGPalette.adaptive(
        light: (0.65, 0.33, 0.02),
        dark: (0.98, 0.75, 0.14)
    )
    static let amberSoft = YGPalette.adaptive(
        light: (0.85, 0.47, 0.02, 0.12),
        dark: (0.98, 0.75, 0.14, 0.16)
    )
    static let greenSoft = YGPalette.adaptive(
        light: (0.09, 0.48, 0.26, 0.11),
        dark: (0.20, 0.83, 0.60, 0.15)
    )
    static let redSoft = YGPalette.adaptive(
        light: (0.78, 0.16, 0.16, 0.10),
        dark: (0.97, 0.44, 0.44, 0.15)
    )
    static let inputBackground = YGPalette.adaptive(
        light: (1.0, 1.0, 1.0, 1.0),
        dark: (1.0, 1.0, 1.0, 0.05)
    )
    static let inputBorder = YGPalette.adaptive(
        light: (0.059, 0.090, 0.165, 0.14),
        dark: (1.0, 1.0, 1.0, 0.14)
    )
}

private struct YGAuthRegionBadge: View {
    let regionCode: String?

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 3, style: .continuous)
        let normalized = YGRegion.normalizedCode(regionCode)
        if normalized == "JP" {
            shape.fill(.white)
                .overlay(
                    Circle()
                        .fill(Color(red: 0.74, green: 0, blue: 0.18))
                        .frame(width: 6.5, height: 6.5)
                )
                .overlay(shape.strokeBorder(Color.primary.opacity(0.14), lineWidth: 0.75))
                .frame(width: 18, height: 12)
        } else if let flag = YGRegion.flag(for: normalized) {
            shape.fill(.white)
                .overlay {
                    Text(flag)
                        .font(.system(size: 13))
                        .minimumScaleFactor(0.5)
                        .lineLimit(1)
                }
                .clipShape(shape)
                .overlay(shape.strokeBorder(Color.primary.opacity(0.14), lineWidth: 0.75))
                .frame(width: 18, height: 12)
        } else {
            Image(systemName: "globe")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .frame(width: 18, height: 12)
        }
    }
}

private struct YGFullWidthProminentButtonStyle: ButtonStyle {
    var height: CGFloat = 34
    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 9, style: .continuous)
        configuration.label
            .font(.yg(13, weight: .semibold))
            .foregroundStyle(ygTheme.buttonText)
            .frame(maxWidth: .infinity)
            .frame(height: height)
            .background(
                shape
                    .fill(ygTheme.accent)
                    .overlay(
                        shape.fill(Color.black.opacity(configuration.isPressed ? 0.14 : (hovering ? 0.06 : 0)))
                    )
            )
            .contentShape(shape)
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.985 : 1)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: hovering)
            .onHover { hovering = $0 }
            .opacity(isEnabled ? 1 : 0.45)
    }
}

// MARK: - Login & Sync Sheet (650 x 364)

@MainActor
struct YGLoginSheetView: View {
    let initialServerURL: String
    let initialIdentifier: String
    let initialRemember: Bool
    let onLogin: (String, String, String, Bool) async throws -> YGAuthSession
    let onSyncAfterLogin: () async throws -> YGCloudSyncSummary
    let onImportLocal: () -> Void
    let onComplete: () -> Void
    let onCancel: (() -> Void)?

    private enum Mode {
        case form
        case syncing
    }

    private enum StepStatus {
        case pending
        case running
        case done
    }

    private enum BannerTone {
        case error
        case warning
    }

    private enum FieldFocus {
        case identifier
        case password
        case server
    }

    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var mode: Mode = .form
    @State private var serverURL: String
    @State private var identifier: String
    @State private var password: String = ""
    @State private var rememberAccount: Bool
    @State private var showPassword = false
    @State private var showServerEditor = false
    @State private var bannerMessage: String?
    @State private var bannerTone: BannerTone = .error
    @State private var highlightPasswordError = false
    @State private var isSubmitting = false

    @State private var syncPercent: Int = 25
    @State private var stepStatuses: [StepStatus] = [.pending, .pending, .pending, .pending]
    @State private var stepDetails: [String] = ["校验中…", "等待登记", "等待拉取", "等待写入"]
    @State private var activeTask: Task<Void, Never>?

    @FocusState private var focusedField: FieldFocus?

    private let hardwareModel = YGDeviceIdentity.friendlyModelName()
    private let localDeviceName = YGDeviceIdentity.displayDeviceName()

    init(
        initialServerURL: String,
        initialIdentifier: String,
        initialRemember: Bool,
        onLogin: @escaping (String, String, String, Bool) async throws -> YGAuthSession,
        onSyncAfterLogin: @escaping () async throws -> YGCloudSyncSummary,
        onImportLocal: @escaping () -> Void,
        onComplete: @escaping () -> Void,
        onCancel: (() -> Void)? = nil
    ) {
        self.initialServerURL = initialServerURL
        self.initialIdentifier = initialIdentifier
        self.initialRemember = initialRemember
        self.onLogin = onLogin
        self.onSyncAfterLogin = onSyncAfterLogin
        self.onImportLocal = onImportLocal
        self.onComplete = onComplete
        self.onCancel = onCancel
        _serverURL = State(initialValue: initialServerURL)
        _identifier = State(initialValue: initialIdentifier)
        _rememberAccount = State(initialValue: initialRemember)
    }

    var body: some View {
        ZStack(alignment: .topLeading) {
            HStack(spacing: 9) {
                leftColumn
                    .frame(width: 220)
                    .frame(maxHeight: .infinity)
                rightCard
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .padding(9)

            HStack(spacing: 6) {
                YGLogo()
                    .frame(width: 15, height: 15)
                Text("YG VPN")
                    .font(.yg(12, weight: .semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(.leading, 18)
            .padding(.top, 14)
            .allowsHitTesting(false)
        }
        .frame(width: 650, height: 364)
        .modifier(YGSheetSurface())
        .onAppear {
            focusedField = identifier.isEmpty ? .identifier : .password
        }
        .onDisappear {
            activeTask?.cancel()
            activeTask = nil
        }
    }

    // MARK: - Left Column

    @ViewBuilder
    private var leftColumn: some View {
        VStack(alignment: .leading, spacing: 0) {
            if mode == .form {
                VStack(alignment: .leading, spacing: 4) {
                    Text("多机自动同步")
                        .font(.yg(10.5, weight: .semibold))
                        .foregroundStyle(ygTheme.accentInk)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(ygTheme.accent.opacity(0.12)))
                        .padding(.bottom, 3)

                    Text("登录 YG VPN")
                        .font(.yg(18, weight: .semibold))
                        .foregroundStyle(.primary)

                    Text("一次登录，自动同步该账号下的专属节点与本机设备凭证。")
                        .font(.yg(11.5))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                VStack(alignment: .leading, spacing: 9) {
                    featurePoint(
                        symbol: "square.stack.3d.up",
                        title: "按账号分发节点",
                        desc: "支持 1 至多个专属节点自动对账"
                    )
                    featurePoint(
                        symbol: "arrow.triangle.branch",
                        title: "多协议自动打包",
                        desc: "Hy2 · Reality · WG 一次同步"
                    )
                    featurePoint(
                        symbol: "lock.shield",
                        title: "本机钥匙串加密缓存",
                        desc: "离线照常连接，多机互不干扰"
                    )
                }
                .padding(.top, 14)

                Spacer(minLength: 6)

                VStack(alignment: .leading, spacing: 6) {
                    Button {
                        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.16)) {
                            showServerEditor.toggle()
                        }
                        if showServerEditor {
                            focusedField = .server
                        }
                    } label: {
                        HStack(spacing: 5) {
                            Image(systemName: "globe")
                                .font(.system(size: 11, weight: .medium))
                            Text("服务器 · \(YGAuthClient.displayHost(for: serverURL))")
                                .font(.yg(11))
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Image(systemName: showServerEditor ? "chevron.up" : "chevron.down")
                                .font(.system(size: 8.5, weight: .semibold))
                        }
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 4)
                        .background(
                            RoundedRectangle(cornerRadius: 6, style: .continuous)
                                .fill(showServerEditor ? YGGlassTokens.wellBackground : Color.clear)
                        )
                    }
                    .buttonStyle(.plain)
                    .help("点击修改控制面服务器地址")

                    if showServerEditor {
                        TextField(YGAuthClient.defaultServerURL, text: $serverURL)
                            .textFieldStyle(.plain)
                            .font(.system(size: 11, design: .monospaced))
                            .padding(.horizontal, 8)
                            .frame(height: 26)
                            .background(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .fill(YGAuthPalette.inputBackground)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                                            .strokeBorder(
                                                focusedField == .server ? ygTheme.accent : YGAuthPalette.inputBorder,
                                                lineWidth: focusedField == .server ? 1.25 : 0.75
                                            )
                                    )
                            )
                            .focused($focusedField, equals: .server)
                            .onSubmit { focusedField = .identifier }
                    }
                }
            } else {
                VStack(alignment: .leading, spacing: 4) {
                    Text("正在初始化本机")
                        .font(.yg(10.5, weight: .semibold))
                        .foregroundStyle(ygTheme.accentInk)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(ygTheme.accent.opacity(0.12)))
                        .padding(.bottom, 3)

                    Text("正在同步节点")
                        .font(.yg(18, weight: .semibold))
                        .foregroundStyle(.primary)

                    Text("正在登记本机设备会话并拉取账号专属节点，完成后自动进入主界面。")
                        .font(.yg(11.5))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                VStack(alignment: .leading, spacing: 11) {
                    featurePoint(
                        symbol: "person",
                        title: "当前账号",
                        desc: identifier.trimmingCharacters(in: .whitespacesAndNewlines)
                    )
                    featurePoint(
                        symbol: "laptopcomputer",
                        title: "设备名称",
                        desc: localDeviceName
                    )
                }
                .padding(.top, 16)

                Spacer(minLength: 6)

                Text("配置加密写入本机登录钥匙串，离线仍可用")
                    .font(.yg(10.5))
                    .foregroundStyle(.tertiary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(.top, 30)
        .padding(.leading, 9)
        .padding(.trailing, 6)
        .padding(.bottom, 4)
    }

    private func featurePoint(symbol: String, title: String, desc: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: symbol)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(ygTheme.accentInk)
                .frame(width: 20, height: 20)
                .background(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .fill(YGGlassTokens.wellBackground)
                )
                .padding(.top, 1)

            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.yg(12, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Text(desc)
                    .font(.yg(10.5))
                    .foregroundStyle(.tertiary)
                    .lineLimit(2)
                    .truncationMode(.middle)
            }
        }
    }

    // MARK: - Right Card

    @ViewBuilder
    private var rightCard: some View {
        VStack(alignment: .leading, spacing: 0) {
            if mode == .form {
                loginFormCard
            } else {
                syncProgressCard
            }
        }
        .padding(.horizontal, 20)
        .padding(.top, 16)
        .padding(.bottom, 12)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .modifier(YGCard(radius: 12))
    }

    @ViewBuilder
    private var loginFormCard: some View {
        HStack(alignment: .center, spacing: 8) {
            Text("账号密码登录")
                .font(.yg(14.5, weight: .semibold))
            Spacer(minLength: 8)
            Text(hardwareModel)
                .font(.yg(11))
                .foregroundStyle(.tertiary)
            if let onCancel {
                Button {
                    onCancel()
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 22, height: 22)
                        .background(Circle().fill(YGGlassTokens.wellBackground))
                }
                .buttonStyle(.plain)
                .keyboardShortcut(.cancelAction)
                .help("关闭登录窗口")
                .accessibilityLabel("关闭")
            }
        }
        .padding(.bottom, 12)

        VStack(alignment: .leading, spacing: 9) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline) {
                    Text("邮箱或用户名")
                        .font(.yg(11.5, weight: .medium))
                        .foregroundStyle(.secondary)
                    Spacer(minLength: 6)
                    Text("请使用 VPN 成员账号")
                        .font(.yg(10.5))
                        .foregroundStyle(.tertiary)
                }
                TextField("VPN 账号用户名或邮箱", text: $identifier)
                    .textFieldStyle(.plain)
                    .font(.yg(13))
                    .padding(.horizontal, 10)
                    .frame(height: 32)
                    .background(inputBoxBackground(focused: focusedField == .identifier, errored: false))
                    .focused($focusedField, equals: .identifier)
                    .onSubmit { focusedField = .password }
                    .onChange(of: identifier) { _ in
                        clearErrorIfNeeded()
                    }
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("密码")
                    .font(.yg(11.5, weight: .medium))
                    .foregroundStyle(.secondary)
                HStack(spacing: 4) {
                    Group {
                        if showPassword {
                            TextField("输入登录密码", text: $password)
                        } else {
                            SecureField("输入登录密码", text: $password)
                        }
                    }
                    .textFieldStyle(.plain)
                    .font(.yg(13))
                    .focused($focusedField, equals: .password)
                    .onSubmit { submitLogin() }
                    .onChange(of: password) { _ in
                        clearErrorIfNeeded()
                    }

                    Button {
                        showPassword.toggle()
                    } label: {
                        Image(systemName: showPassword ? "eye.slash" : "eye")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                            .frame(width: 24, height: 24)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help(showPassword ? "隐藏密码" : "显示密码")
                    .accessibilityLabel(showPassword ? "隐藏密码" : "显示密码")
                }
                .padding(.leading, 10)
                .padding(.trailing, 4)
                .frame(height: 32)
                .background(inputBoxBackground(focused: focusedField == .password, errored: highlightPasswordError))
            }
        }

        HStack {
            Button {
                rememberAccount.toggle()
            } label: {
                HStack(spacing: 6) {
                    Image(systemName: rememberAccount ? "checkmark.square.fill" : "square")
                        .font(.system(size: 13))
                        .foregroundStyle(rememberAccount ? ygTheme.accent : Color.secondary)
                    Text("记住此账号")
                        .font(.yg(12))
                        .foregroundStyle(.secondary)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Spacer()

            Button("忘记密码？") {
                bannerTone = .warning
                highlightPasswordError = false
                bannerMessage = "私有部署请联系管理员在控制台重置密码。"
            }
            .buttonStyle(.plain)
            .font(.yg(11.5))
            .foregroundStyle(.tertiary)
        }
        .padding(.top, 9)

        if let bannerMessage {
            HStack(spacing: 6) {
                Image(systemName: bannerTone == .error ? "exclamationmark.circle.fill" : "info.circle.fill")
                    .font(.system(size: 12))
                Text(bannerMessage)
                    .font(.yg(11.5))
                    .lineLimit(3)
                    .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
            }
            .foregroundStyle(bannerTone == .error ? YGPalette.destructive : YGAuthPalette.amber)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(bannerTone == .error ? YGAuthPalette.redSoft : YGAuthPalette.amberSoft)
            )
            .padding(.top, 8)
        }

        Button {
            submitLogin()
        } label: {
            HStack(spacing: 6) {
                Text("登录并同步专属节点")
                Image(systemName: "arrow.right")
                    .font(.system(size: 11.5, weight: .semibold))
            }
        }
        .buttonStyle(YGFullWidthProminentButtonStyle(height: 34))
        .disabled(isSubmitting)
        .padding(.top, bannerMessage == nil ? 14 : 10)

        Spacer(minLength: 6)

        Rectangle()
            .fill(YGGlassTokens.hairlineSubtle)
            .frame(height: 1)
            .padding(.bottom, 8)

        HStack(spacing: 3) {
            Spacer(minLength: 0)
            Text("暂不登录，")
                .font(.yg(11.5))
                .foregroundStyle(.tertiary)
            Button("仅导入本地配置 (.conf / .ygnode / .yaml)") {
                onImportLocal()
            }
            .buttonStyle(.plain)
            .font(.yg(11.5, weight: .medium))
            .foregroundStyle(ygTheme.accentInk)
            Spacer(minLength: 0)
        }
    }

    @ViewBuilder
    private var syncProgressCard: some View {
        HStack(alignment: .firstTextBaseline) {
            Text("同步进度")
                .font(.yg(14.5, weight: .semibold))
            Spacer()
            Text("\(syncPercent)%")
                .font(.yg(12, weight: .semibold))
                .foregroundStyle(.secondary)
                .monospacedDigit()
        }
        .padding(.bottom, 12)

        VStack(spacing: 9) {
            syncStepRow(index: 0, title: "验证账号与设备会话")
            syncStepRow(index: 1, title: "登记本机设备会话")
            syncStepRow(index: 2, title: "拉取账号专属节点")
            syncStepRow(index: 3, title: "写入本机钥匙串并就绪")
        }

        Spacer(minLength: 8)

        HStack {
            Text(syncPercent == 100 ? "全部配置已同步就绪，正在进入主界面…" : "请稍候，同步过程不会中断现有本地缓存")
                .font(.yg(11.5))
                .foregroundStyle(syncPercent == 100 ? YGPalette.connected : .secondary)
            Spacer()
        }
        .padding(.top, 4)
    }

    private func syncStepRow(index: Int, title: String) -> some View {
        let status = stepStatuses[index]
        let detail = stepDetails[index]
        let shape = RoundedRectangle(cornerRadius: 9, style: .continuous)

        return HStack(spacing: 9) {
            stepIndicator(index: index, status: status)
            Text(title)
                .font(.yg(12.5, weight: status == .running ? .semibold : .medium))
                .foregroundStyle(status == .pending ? .secondary : .primary)
                .lineLimit(1)
            Spacer(minLength: 6)
            Text(detail)
                .font(.yg(11))
                .foregroundStyle(status == .done ? YGPalette.connected : .secondary)
                .monospacedDigit()
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .padding(.horizontal, 11)
        .frame(height: 40)
        .background(
            shape
                .fill(status == .running ? ygTheme.accent.opacity(0.11) : YGGlassTokens.wellBackground)
                .overlay(
                    shape.strokeBorder(
                        status == .running ? ygTheme.accent.opacity(0.28) : Color.clear,
                        lineWidth: 0.75
                    )
                )
        )
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.18), value: status)
    }

    @ViewBuilder
    private func stepIndicator(index: Int, status: StepStatus) -> some View {
        switch status {
        case .done:
            Image(systemName: "checkmark")
                .font(.system(size: 9.5, weight: .bold))
                .foregroundStyle(YGPalette.connected)
                .frame(width: 18, height: 18)
                .background(Circle().fill(YGAuthPalette.greenSoft))
        case .running:
            if reduceMotion {
                Circle()
                    .fill(ygTheme.accent)
                    .frame(width: 8, height: 8)
                    .frame(width: 18, height: 18)
            } else {
                ProgressView()
                    .controlSize(.small)
                    .scaleEffect(0.72)
                    .frame(width: 18, height: 18)
            }
        case .pending:
            Text("\(index + 1)")
                .font(.yg(10.5, weight: .semibold))
                .foregroundStyle(.tertiary)
                .frame(width: 18, height: 18)
                .background(Circle().fill(YGGlassTokens.hairline))
        }
    }

    private func inputBoxBackground(focused: Bool, errored: Bool) -> some View {
        let shape = RoundedRectangle(cornerRadius: 8, style: .continuous)
        let borderColor: Color = errored
            ? YGPalette.destructive
            : (focused ? ygTheme.accent : YGAuthPalette.inputBorder)
        return shape
            .fill(YGAuthPalette.inputBackground)
            .overlay(
                shape.strokeBorder(borderColor, lineWidth: (focused || errored) ? 1.25 : 0.75)
            )
    }

    private func clearErrorIfNeeded() {
        if bannerMessage != nil || highlightPasswordError {
            bannerMessage = nil
            highlightPasswordError = false
        }
    }

    private func submitLogin() {
        guard !isSubmitting else { return }
        let trimmedIdentifier = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedIdentifier.isEmpty, !password.isEmpty else {
            bannerTone = .error
            highlightPasswordError = password.isEmpty
            bannerMessage = YGAuthError.missingCredentials.localizedDescription
            return
        }
        let normalizedServer: String
        do {
            normalizedServer = try YGAuthClient.normalizeServerURL(serverURL)
            serverURL = normalizedServer
        } catch {
            bannerTone = .warning
            showServerEditor = true
            focusedField = .server
            bannerMessage = error.localizedDescription
            return
        }

        bannerMessage = nil
        highlightPasswordError = false
        isSubmitting = true
        mode = .syncing
        syncPercent = 25
        stepStatuses = [.running, .pending, .pending, .pending]
        stepDetails = ["正在验证…", "等待登记", "等待拉取", "等待写入"]

        let pauseShort: UInt64 = reduceMotion ? 40_000_000 : 180_000_000
        let pauseDone: UInt64 = reduceMotion ? 120_000_000 : 480_000_000
        let submittedPassword = password
        let submittedRemember = rememberAccount

        activeTask?.cancel()
        activeTask = Task { @MainActor in
            do {
                let session = try await onLogin(normalizedServer, trimmedIdentifier, submittedPassword, submittedRemember)
                guard !Task.isCancelled else { return }

                stepStatuses[0] = .done
                stepDetails[0] = "已签发令牌"
                stepStatuses[1] = .running
                stepDetails[1] = session.device?.deviceName ?? localDeviceName
                syncPercent = 50
                try? await Task.sleep(nanoseconds: pauseShort)
                guard !Task.isCancelled else { return }

                stepStatuses[1] = .done
                stepDetails[1] = session.device?.tunnelIP.flatMap { $0.isEmpty ? nil : $0 } ?? "已登记本机"
                stepStatuses[2] = .running
                stepDetails[2] = "拉取中…"
                syncPercent = 75

                let summary = try await onSyncAfterLogin()
                guard !Task.isCancelled else { return }

                stepStatuses[2] = .done
                if summary.totalCloudNodes == 0 {
                    stepDetails[2] = "暂无分配节点"
                } else if summary.maintenanceCount > 0 {
                    stepDetails[2] = "\(summary.onlineCount) 个可用 · \(summary.maintenanceCount) 维护中"
                } else {
                    stepDetails[2] = "已同步 \(summary.totalCloudNodes) 个节点"
                }
                stepStatuses[3] = .running
                stepDetails[3] = "写入钥匙串…"
                syncPercent = 92
                try? await Task.sleep(nanoseconds: pauseShort)
                guard !Task.isCancelled else { return }

                stepStatuses[3] = .done
                stepDetails[3] = "配置已就绪"
                syncPercent = 100
                try? await Task.sleep(nanoseconds: pauseDone)
                guard !Task.isCancelled else { return }

                isSubmitting = false
                onComplete()
            } catch {
                guard !Task.isCancelled else { return }
                isSubmitting = false
                mode = .form
                if let authError = error as? YGAuthError {
                    bannerTone = authError.isWarningStyle ? .warning : .error
                    if case .invalidCredentials = authError {
                        highlightPasswordError = true
                    }
                    if case .serverUnreachable = authError {
                        showServerEditor = true
                    }
                    bannerMessage = authError.localizedDescription
                } else {
                    bannerTone = .error
                    bannerMessage = error.localizedDescription
                }
            }
        }
    }
}

// MARK: - Main Window Account Page

@MainActor
struct YGAccountPageView: View {
    let account: YGAccountUIState
    let onOpenLogin: () -> Void
    let onSyncNow: () -> Void
    let onRevokeDevice: (String) async throws -> Void
    let onToggleAutoSync: (Bool) -> Void
    let onSelectCloudNode: ((String) -> Void)?

    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var devicePendingRevoke: YGAuthDevice?
    @State private var revokingDeviceID: String?
    @State private var actionError: String?

    var body: some View {
        if !account.hasSession {
            signedOutView
        } else {
            ScrollView(.vertical, showsIndicators: false) {
                VStack(alignment: .leading, spacing: 8) {
                    if let err = actionError ?? account.errorMessage, !err.isEmpty {
                        HStack(spacing: 7) {
                            Image(systemName: account.isExpired ? "exclamationmark.triangle.fill" : "exclamationmark.circle.fill")
                                .font(.system(size: 12))
                            Text(err)
                                .font(.yg(11.5))
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: 6)
                            if account.isExpired {
                                Button("重新登录", action: onOpenLogin)
                                    .buttonStyle(.plain)
                                    .font(.yg(11.5, weight: .semibold))
                                    .underline()
                            }
                        }
                        .foregroundStyle(account.isExpired ? YGAuthPalette.amber : YGPalette.destructive)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 7)
                        .background(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .fill(account.isExpired ? YGAuthPalette.amberSoft : YGAuthPalette.redSoft)
                        )
                    }

                    profileCard
                    cloudNodesCard
                    devicesCard
                }
                .padding(.bottom, 4)
            }
            .alert(
                "移除设备「\(devicePendingRevoke?.deviceName ?? "")」？",
                isPresented: Binding(
                    get: { devicePendingRevoke != nil },
                    set: { if !$0 { devicePendingRevoke = nil } }
                )
            ) {
                Button("取消", role: .cancel) {
                    devicePendingRevoke = nil
                }
                Button("移除设备", role: .destructive) {
                    if let target = devicePendingRevoke {
                        devicePendingRevoke = nil
                        performRevoke(target)
                    }
                }
            } message: {
                Text("移除后该设备的登录会话将被远端吊销，下次同步时无法再拉取云端节点配置。")
            }
        }
    }

    // MARK: - Signed Out Guidance

    private var signedOutView: some View {
        VStack(spacing: 0) {
            Spacer(minLength: 8)
            VStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 12, style: .continuous)
                        .fill(ygTheme.accent.opacity(0.12))
                        .frame(width: 44, height: 44)
                    YGLogo()
                        .frame(width: 22, height: 22)
                }

                VStack(spacing: 4) {
                    Text("登录 YG VPN 账号")
                        .font(.yg(15, weight: .semibold))
                    Text("登录后可按账号自动同步管理员分配的 1 至多个专属节点，并统一管理已登录的 Mac 设备。未登录时仍可继续使用本地导入配置。")
                        .font(.yg(12))
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 360)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Button("登录账号…", action: onOpenLogin)
                    .buttonStyle(YGProminentButtonStyle())
                    .padding(.top, 4)

                HStack(spacing: 5) {
                    Image(systemName: "globe")
                        .font(.system(size: 10.5))
                    Text("当前服务器：\(account.serverHost)")
                        .font(.yg(11))
                }
                .foregroundStyle(.tertiary)
                .padding(.top, 2)
            }
            .padding(.horizontal, 24)
            .padding(.vertical, 24)
            .frame(maxWidth: .infinity)
            .modifier(YGCard(radius: 12))
            Spacer(minLength: 8)
        }
    }

    // MARK: - Card 1: Profile & Sync Status

    private var profileCard: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                ZStack {
                    Circle()
                        .fill(ygTheme.accent)
                        .frame(width: 34, height: 34)
                    Text(account.avatarInitial)
                        .font(.yg(14, weight: .semibold))
                        .foregroundStyle(ygTheme.buttonText)
                }

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(account.username.isEmpty ? "已登录用户" : account.username)
                            .font(.yg(13.5, weight: .semibold))
                            .lineLimit(1)

                        Text(account.role)
                            .font(.yg(10, weight: .semibold))
                            .foregroundStyle(ygTheme.accentInk)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 1.5)
                            .background(Capsule().fill(ygTheme.accent.opacity(0.12)))

                        syncStatusBadge
                    }

                    Text(accountSubline)
                        .font(.yg(11.5))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }

                Spacer(minLength: 8)

                if account.isExpired {
                    Button("重新登录", action: onOpenLogin)
                        .buttonStyle(YGProminentButtonStyle(compact: true))
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)

            Rectangle()
                .fill(YGGlassTokens.hairline)
                .frame(height: 1)
                .padding(.horizontal, 14)

            HStack(spacing: 10) {
                Text("启动时自动同步节点")
                    .font(.yg(12.5))
                Spacer()
                Toggle("启动时自动同步节点", isOn: Binding(
                    get: { account.autoSyncOnLaunch },
                    set: { onToggleAutoSync($0) }
                ))
                .labelsHidden()
                .toggleStyle(YGSwitchStyle(size: .small))
            }
            .padding(.horizontal, 14)
            .frame(height: 34)
        }
        .modifier(YGCard(radius: 12))
    }

    private var accountSubline: String {
        let email = account.email.trimmingCharacters(in: .whitespacesAndNewlines)
        if email.isEmpty {
            return account.serverHost
        }
        return "\(email) · \(account.serverHost)"
    }

    @ViewBuilder
    private var syncStatusBadge: some View {
        if account.isSyncing {
            HStack(spacing: 4) {
                if !reduceMotion {
                    ProgressView().controlSize(.mini).scaleEffect(0.75)
                }
                Text("同步中…")
                    .font(.yg(10.5, weight: .medium))
            }
            .foregroundStyle(ygTheme.accentInk)
            .padding(.horizontal, 8)
            .padding(.vertical, 2)
            .background(Capsule().fill(ygTheme.accent.opacity(0.12)))
        } else if account.isExpired {
            HStack(spacing: 4) {
                Circle().fill(YGAuthPalette.amber).frame(width: 5.5, height: 5.5)
                Text("登录已过期")
                    .font(.yg(10.5, weight: .medium))
            }
            .foregroundStyle(YGAuthPalette.amber)
            .padding(.horizontal, 8)
            .padding(.vertical, 2)
            .background(Capsule().fill(YGAuthPalette.amberSoft))
        } else {
            HStack(spacing: 4) {
                Circle().fill(YGPalette.connected).frame(width: 5.5, height: 5.5)
                Text("已同步 · \(YGAuthClient.relativeTimeText(from: account.lastSyncedAt))")
                    .font(.yg(10.5, weight: .medium))
            }
            .foregroundStyle(YGPalette.connected)
            .padding(.horizontal, 8)
            .padding(.vertical, 2)
            .background(Capsule().fill(YGAuthPalette.greenSoft))
        }
    }

    // MARK: - Card 2: Cloud Assigned Nodes

    private var cloudNodesCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("云端已分配节点")
                    .font(.yg(12, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("v\(account.syncVersion) · \(account.cloudNodes.count) 个节点")
                    .font(.yg(11))
                    .foregroundStyle(.tertiary)
                    .monospacedDigit()
            }

            if account.cloudNodes.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "server.rack")
                        .font(.system(size: 13))
                        .foregroundStyle(.tertiary)
                    Text("管理员尚未给此账号分配节点，请联系管理员在控制台授权")
                        .font(.yg(11.5))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 11)
                .overlay(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .strokeBorder(YGGlassTokens.hairline, style: StrokeStyle(lineWidth: 1, dash: [4, 3]))
                )
            } else {
                let columns = [
                    GridItem(.flexible(minimum: 0), spacing: 8),
                    GridItem(.flexible(minimum: 0), spacing: 8)
                ]
                LazyVGrid(columns: columns, spacing: 8) {
                    ForEach(account.cloudNodes) { node in
                        cloudNodeTile(node)
                    }
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .modifier(YGCard(radius: 12))
    }

    private func cloudNodeTile(_ node: YGCloudNodeSummary) -> some View {
        let isMaintenance = node.status.lowercased() != "online"
        let shape = RoundedRectangle(cornerRadius: 9, style: .continuous)
        return Button {
            onSelectCloudNode?(node.id)
        } label: {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 6) {
                    YGAuthRegionBadge(regionCode: node.regionCode)
                    Text(node.name)
                        .font(.yg(12, weight: .semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer(minLength: 4)
                    if isMaintenance {
                        Text(node.status.lowercased() == "maintenance" ? "维护中" : "不可用")
                            .font(.yg(9.5, weight: .semibold))
                            .foregroundStyle(YGAuthPalette.amber)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Capsule().fill(YGAuthPalette.amberSoft))
                    } else {
                        Circle()
                            .fill(YGPalette.connected)
                            .frame(width: 6, height: 6)
                    }
                }

                if !node.protocols.isEmpty {
                    HStack(spacing: 4) {
                        ForEach(Array(node.protocols.prefix(4).enumerated()), id: \.offset) { _, proto in
                            Text(proto)
                                .font(.yg(10))
                                .foregroundStyle(.secondary)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(
                                    RoundedRectangle(cornerRadius: 4, style: .continuous)
                                        .fill(YGGlassTokens.wellBackground)
                                )
                                .lineLimit(1)
                        }
                        Spacer(minLength: 0)
                    }
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                shape
                    .fill(node.isSelected ? ygTheme.accent.opacity(0.08) : YGGlassTokens.subbarBackground)
                    .overlay(
                        shape.strokeBorder(
                            node.isSelected ? ygTheme.accent.opacity(0.35) : YGGlassTokens.hairlineSubtle,
                            lineWidth: 0.75
                        )
                    )
            )
            .contentShape(shape)
        }
        .buttonStyle(.plain)
        .disabled(isMaintenance)
        .opacity(isMaintenance ? 0.62 : 1)
        .help(isMaintenance ? "该节点正在维护中，暂不可连接" : "点击查看或切换到「\(node.name)」")
    }

    // MARK: - Card 3: Logged-in Devices

    private var devicesCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("已登录设备")
                    .font(.yg(12, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text("\(account.devices.count) / \(account.maxDevices) 台")
                    .font(.yg(11))
                    .foregroundStyle(.tertiary)
                    .monospacedDigit()
            }

            if account.devices.isEmpty {
                Text("暂无已登记设备记录")
                    .font(.yg(11.5))
                    .foregroundStyle(.tertiary)
                    .padding(.vertical, 6)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(account.devices.enumerated()), id: \.element.id) { index, device in
                        if index > 0 {
                            Rectangle()
                                .fill(YGGlassTokens.hairlineSubtle)
                                .frame(height: 1)
                        }
                        deviceRow(device)
                    }
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .modifier(YGCard(radius: 12))
    }

    private func deviceRow(_ device: YGAuthDevice) -> some View {
        let isCurrent = device.isCurrent == true || device.id == account.currentDeviceID
        let isRevoking = revokingDeviceID == device.id

        return HStack(spacing: 8) {
            Image(systemName: deviceSymbol(for: device.deviceName))
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .frame(width: 24, height: 24)
                .background(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .fill(YGGlassTokens.wellBackground)
                )

            VStack(alignment: .leading, spacing: 1) {
                HStack(spacing: 5) {
                    Text(device.deviceName)
                        .font(.yg(12.5, weight: .medium))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if isCurrent {
                        Text("本机")
                            .font(.yg(9.5, weight: .semibold))
                            .foregroundStyle(ygTheme.accentInk)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(
                                RoundedRectangle(cornerRadius: 4, style: .continuous)
                                    .fill(ygTheme.accent.opacity(0.14))
                            )
                    }
                }

                let metaParts: [String] = [
                    device.osVersion.flatMap { $0.isEmpty ? nil : $0 },
                    YGAuthClient.relativeTimeText(fromISO: device.lastSeenAt) + "活跃"
                ].compactMap { $0 }

                Text(metaParts.joined(separator: " · "))
                    .font(.yg(10.5))
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
            }

            Spacer(minLength: 6)

            if let ip = device.tunnelIP?.trimmingCharacters(in: .whitespacesAndNewlines), !ip.isEmpty {
                Text(ip)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            if !isCurrent {
                if isRevoking {
                    ProgressView()
                        .controlSize(.mini)
                        .frame(width: 40)
                } else {
                    Button("移除") {
                        devicePendingRevoke = device
                    }
                    .buttonStyle(YGRemoveDeviceButtonStyle())
                    .disabled(revokingDeviceID != nil || account.isExpired)
                }
            }
        }
        .padding(.vertical, 7)
    }

    private func deviceSymbol(for name: String) -> String {
        let lower = name.lowercased()
        if lower.contains("mini") { return "macmini" }
        if lower.contains("studio") { return "macstudio" }
        if lower.contains("imac") { return "desktopcomputer" }
        if lower.contains("iphone") { return "iphone" }
        if lower.contains("ipad") { return "ipad" }
        return "laptopcomputer"
    }

    private func performRevoke(_ device: YGAuthDevice) {
        revokingDeviceID = device.id
        actionError = nil
        Task { @MainActor in
            defer { revokingDeviceID = nil }
            do {
                try await onRevokeDevice(device.id)
            } catch {
                actionError = error.localizedDescription
            }
        }
    }
}

private struct YGRemoveDeviceButtonStyle: ButtonStyle {
    @State private var hovering = false
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 6, style: .continuous)
        configuration.label
            .font(.yg(11, weight: .medium))
            .foregroundStyle(hovering ? YGPalette.destructive : Color.secondary)
            .padding(.horizontal, 8)
            .frame(height: 22)
            .background(
                shape
                    .fill(hovering ? YGAuthPalette.redSoft : YGGlassTokens.wellBackground)
                    .overlay(
                        shape.strokeBorder(hovering ? Color.clear : YGGlassTokens.hairline, lineWidth: 0.75)
                    )
            )
            .contentShape(shape)
            .onHover { hovering = $0 }
            .opacity(isEnabled ? 1 : 0.45)
    }
}

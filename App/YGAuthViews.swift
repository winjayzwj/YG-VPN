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

// MARK: - Built-in Animal Avatar Catalog & View

struct YGAvatarItem: Identifiable, Hashable, Sendable {
    let id: String
    let name: String
}

enum YGAvatarCatalog {
    static let all: [YGAvatarItem] = [
        YGAvatarItem(id: "A01", name: "柴犬"),
        YGAvatarItem(id: "A02", name: "大熊猫"),
        YGAvatarItem(id: "A03", name: "橘猫"),
        YGAvatarItem(id: "A04", name: "垂耳兔"),
        YGAvatarItem(id: "A05", name: "狐狸"),
        YGAvatarItem(id: "A06", name: "小企鹅"),
        YGAvatarItem(id: "A07", name: "小棕熊"),
        YGAvatarItem(id: "A08", name: "考拉"),
        YGAvatarItem(id: "A09", name: "柯基"),
        YGAvatarItem(id: "A10", name: "水豚"),
        YGAvatarItem(id: "A11", name: "小熊猫"),
        YGAvatarItem(id: "A12", name: "海豹"),
        YGAvatarItem(id: "A13", name: "青蛙"),
        YGAvatarItem(id: "A14", name: "小黄鸭"),
        YGAvatarItem(id: "A15", name: "小猪"),
        YGAvatarItem(id: "A16", name: "小绵羊"),
        YGAvatarItem(id: "A17", name: "小奶牛"),
        YGAvatarItem(id: "A18", name: "小狮子"),
        YGAvatarItem(id: "A19", name: "小老虎"),
        YGAvatarItem(id: "A20", name: "猫头鹰"),
        YGAvatarItem(id: "A21", name: "小象"),
        YGAvatarItem(id: "A22", name: "小恐龙"),
        YGAvatarItem(id: "A23", name: "小鲸鱼"),
        YGAvatarItem(id: "A24", name: "小章鱼"),
        YGAvatarItem(id: "A25", name: "海獭"),
        YGAvatarItem(id: "A26", name: "小刺猬"),
        YGAvatarItem(id: "A27", name: "羊驼"),
        YGAvatarItem(id: "A28", name: "浣熊"),
        YGAvatarItem(id: "A29", name: "树懒"),
        YGAvatarItem(id: "A30", name: "仓鼠")
    ]

    private static let itemsByID: [String: YGAvatarItem] = Dictionary(
        uniqueKeysWithValues: all.map { ($0.id, $0) }
    )

    private final class ImageCacheStore: @unchecked Sendable {
        private let lock = NSLock()
        private var cache: [String: NSImage] = [:]

        func image(for id: String, loader: () -> NSImage?) -> NSImage? {
            lock.lock()
            if let existing = cache[id] {
                lock.unlock()
                return existing
            }
            lock.unlock()

            guard let loaded = loader() else { return nil }

            lock.lock()
            cache[id] = loaded
            lock.unlock()
            return loaded
        }
    }

    private static let cacheStore = ImageCacheStore()

    static func normalizedID(_ id: String?) -> String? {
        guard let raw = id?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else {
            return nil
        }
        let upper = raw.uppercased()
        return itemsByID[upper] != nil ? upper : nil
    }

    static func item(for id: String?) -> YGAvatarItem? {
        guard let normalized = normalizedID(id) else { return nil }
        return itemsByID[normalized]
    }

    static func displayName(for id: String?) -> String {
        item(for: id)?.name ?? "默认首字母"
    }

    static func image(for id: String?) -> NSImage? {
        guard let cleanID = normalizedID(id) else { return nil }
        return cacheStore.image(for: cleanID) {
            if let url = Bundle.main.url(forResource: cleanID, withExtension: "jpg", subdirectory: "Avatars"),
               let image = NSImage(contentsOf: url) {
                return image
            }
            if let resourceURL = Bundle.main.resourceURL {
                let directURL = resourceURL
                    .appendingPathComponent("Avatars", isDirectory: true)
                    .appendingPathComponent("\(cleanID).jpg")
                if FileManager.default.fileExists(atPath: directURL.path),
                   let image = NSImage(contentsOf: directURL) {
                    return image
                }
            }
            if let flatURL = Bundle.main.url(forResource: cleanID, withExtension: "jpg"),
               let image = NSImage(contentsOf: flatURL) {
                return image
            }
            return nil
        }
    }
}

struct YGAvatarView: View {
    let avatarID: String?
    let fallbackInitial: String
    let size: CGFloat

    @Environment(\.ygTheme) private var ygTheme

    var body: some View {
        if let nsImage = YGAvatarCatalog.image(for: avatarID) {
            Image(nsImage: nsImage)
                .resizable()
                .interpolation(.high)
                .scaledToFill()
                .frame(width: size, height: size)
                .clipShape(Circle())
                .overlay(
                    Circle().strokeBorder(Color.primary.opacity(0.10), lineWidth: 0.75)
                )
        } else {
            let trimmed = fallbackInitial.trimmingCharacters(in: .whitespacesAndNewlines)
            let initial = trimmed.isEmpty ? "Y" : String(trimmed.prefix(1)).uppercased()
            ZStack {
                Circle()
                    .fill(ygTheme.accent)
                    .frame(width: size, height: size)
                Text(initial)
                    .font(.yg(max(9.5, size * 0.44), weight: size <= 20 ? .bold : .semibold))
                    .foregroundStyle(ygTheme.buttonText)
            }
        }
    }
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
        let pressed = isEnabled && configuration.isPressed
        configuration.label
            .font(.yg(13, weight: .semibold))
            .foregroundStyle(ygTheme.buttonText)
            .frame(maxWidth: .infinity)
            .frame(height: height)
            .background(
                shape
                    .fill(ygTheme.accent)
                    .overlay(
                        shape.fill(Color.black.opacity(pressed ? 0.14 : (hovering ? 0.06 : 0)))
                    )
            )
            .contentShape(shape)
            .scaleEffect(pressed && !reduceMotion ? 0.985 : 1)
            .animation(YGMotion.hover(reduced: reduceMotion), value: hovering)
            .animation(pressed ? nil : YGMotion.pressRelease(reduced: reduceMotion), value: pressed)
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
                Text("意构加速")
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

                    Text("登录意构加速")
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
                            .font(.ygMono(11))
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
    var onUpdateProfile: ((String?, String?) async throws -> Void)? = nil
    var onChangePassword: ((String, String) async throws -> Int)? = nil

    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var devicePendingRevoke: YGAuthDevice?
    @State private var revokingDeviceID: String?
    @State private var actionError: String?
    @State private var successBanner: String?
    @State private var showingEditProfile = false
    @State private var showingChangePassword = false

    var body: some View {
        if !account.hasSession {
            signedOutView
        } else {
            ScrollView(.vertical, showsIndicators: false) {
                VStack(alignment: .leading, spacing: 8) {
                    if let okMsg = successBanner, !okMsg.isEmpty {
                        HStack(spacing: 7) {
                            Image(systemName: "checkmark.circle.fill")
                                .font(.system(size: 12))
                            Text(okMsg)
                                .font(.yg(11.5))
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: 6)
                            Button {
                                successBanner = nil
                            } label: {
                                Image(systemName: "xmark")
                                    .font(.system(size: 9.5, weight: .semibold))
                                    .frame(width: 18, height: 18)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel("关闭提示")
                        }
                        .foregroundStyle(YGPalette.connected)
                        .padding(.horizontal, 11)
                        .padding(.vertical, 7)
                        .background(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .fill(YGAuthPalette.greenSoft)
                        )
                    }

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
                    monthlyTrafficCard
                    cloudNodesCard
                    devicesCard
                }
                .padding(.bottom, 4)
            }
            .sheet(isPresented: $showingEditProfile) {
                YGEditProfileSheetView(
                    currentUsername: account.username,
                    currentAvatarID: account.avatarId,
                    onSave: { newUsername, newAvatarID in
                        guard let onUpdateProfile else { throw YGAuthError.serverUnreachable }
                        try await onUpdateProfile(newUsername, newAvatarID)
                        actionError = nil
                        successBanner = "账号资料已更新。"
                        showingEditProfile = false
                    },
                    onCancel: {
                        showingEditProfile = false
                    }
                )
            }
            .sheet(isPresented: $showingChangePassword) {
                YGChangePasswordSheetView(
                    onSubmit: { currentPassword, newPassword in
                        guard let onChangePassword else { throw YGAuthError.serverUnreachable }
                        let revoked = try await onChangePassword(currentPassword, newPassword)
                        actionError = nil
                        if revoked > 0 {
                            successBanner = "密码已更新，其他 \(revoked) 台设备已自动下线。"
                        } else {
                            successBanner = "密码已更新，当前设备会话保持在线。"
                        }
                        showingChangePassword = false
                    },
                    onCancel: {
                        showingChangePassword = false
                    }
                )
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
                    Text("登录意构加速账号")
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
        let canEdit = !account.isExpired && onUpdateProfile != nil
        return VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Button {
                    if canEdit {
                        showingEditProfile = true
                    }
                } label: {
                    YGAvatarView(
                        avatarID: account.avatarId,
                        fallbackInitial: account.avatarInitial,
                        size: 36
                    )
                }
                .buttonStyle(.plain)
                .disabled(!canEdit)
                .help(canEdit ? "点击编辑用户名或更换内置动物头像" : "请先重新登录以编辑资料")
                .accessibilityLabel("账号头像")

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
                } else {
                    HStack(spacing: 6) {
                        if onUpdateProfile != nil {
                            Button("编辑资料") {
                                showingEditProfile = true
                            }
                            .buttonStyle(YGAccountActionButtonStyle())
                            .help("修改用户名或选择 30 款内置动物头像")
                        }
                        if onChangePassword != nil {
                            Button("修改密码") {
                                showingChangePassword = true
                            }
                            .buttonStyle(YGAccountActionButtonStyle())
                            .help("修改当前账号密码并自动下线其他设备")
                        }
                    }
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

    // MARK: - Card 1.5: Monthly Traffic & Node Quota

    private var resolvedPeriodMonth: String {
        if let m = account.monthlyTraffic?.periodMonth, !m.isEmpty {
            return m
        }
        if let nodeMonth = account.cloudNodes.compactMap({ $0.monthlyTraffic?.periodMonth }).first(where: { !$0.isEmpty }) {
            return nodeMonth
        }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "Asia/Shanghai") ?? .current
        formatter.dateFormat = "yyyy-MM"
        return formatter.string(from: Date())
    }

    private var monthlyTrafficCard: some View {
        let userTraffic = account.monthlyTraffic
        let totalBytes = userTraffic?.totalBytes ?? 0
        let rxBytes = userTraffic?.rxBytes ?? 0
        let txBytes = userTraffic?.txBytes ?? 0

        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center) {
                Text("本月流量")
                    .font(.yg(12, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                Text(resolvedPeriodMonth)
                    .font(.ygMono(10.5, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(.tertiary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1.5)
                    .background(Capsule().fill(YGGlassTokens.wellBackground))
            }

            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(YGDisplay.bytes(Double(totalBytes)))
                    .font(.ygMono(17, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(.primary)

                Spacer(minLength: 6)

                HStack(spacing: 8) {
                    HStack(spacing: 3) {
                        Image(systemName: "arrow.down")
                            .font(.system(size: 9.5, weight: .semibold))
                            .foregroundStyle(.tertiary)
                        Text(YGDisplay.bytes(Double(rxBytes)))
                    }
                    Text("·")
                        .foregroundStyle(.tertiary)
                    HStack(spacing: 3) {
                        Image(systemName: "arrow.up")
                            .font(.system(size: 9.5, weight: .semibold))
                            .foregroundStyle(.tertiary)
                        Text(YGDisplay.bytes(Double(txBytes)))
                    }
                }
                .font(.yg(11.5))
                .monospacedDigit()
                .foregroundStyle(.secondary)
            }

            if !account.cloudNodes.isEmpty {
                Rectangle()
                    .fill(YGGlassTokens.hairlineSubtle)
                    .frame(height: 1)

                VStack(alignment: .leading, spacing: 7) {
                    ForEach(account.cloudNodes) { node in
                        nodeQuotaProgressRow(node)
                    }
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .modifier(YGCard(radius: 12))
    }

    private func nodeQuotaProgressRow(_ node: YGCloudNodeSummary) -> some View {
        let fallbackQuota = node.monthlyQuotaBytes ?? YGNodeTrafficSummary.defaultMonthlyQuotaBytes
        let traffic = node.monthlyTraffic ?? YGNodeTrafficSummary(
            periodMonth: resolvedPeriodMonth,
            rxBytes: 0,
            txBytes: 0,
            totalBytes: 0,
            monthlyQuotaBytes: fallbackQuota
        )
        let barColor: Color = traffic.isExceeded
            ? YGPalette.destructive
            : (traffic.isWarning ? YGAuthPalette.amber : ygTheme.accent)
        let percentText = String(format: "%.1f%%", traffic.usagePercent)

        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                YGAuthRegionBadge(regionCode: node.regionCode)
                Text(node.name)
                    .font(.yg(11.5, weight: .medium))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.middle)

                if traffic.isExceeded {
                    Text("已超额")
                        .font(.yg(9.5, weight: .semibold))
                        .foregroundStyle(YGPalette.destructive)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Capsule().fill(YGAuthPalette.redSoft))
                } else if traffic.isWarning {
                    Text("高用量")
                        .font(.yg(9.5, weight: .semibold))
                        .foregroundStyle(YGAuthPalette.amber)
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Capsule().fill(YGAuthPalette.amberSoft))
                }

                Spacer(minLength: 6)

                Text("\(YGDisplay.bytes(Double(traffic.totalBytes))) / \(YGDisplay.bytes(Double(traffic.monthlyQuotaBytes)))")
                    .font(.yg(11))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .lineLimit(1)

                Text(percentText)
                    .font(.ygMono(10.5, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(traffic.isExceeded ? YGPalette.destructive : (traffic.isWarning ? YGAuthPalette.amber : .secondary))
                    .frame(minWidth: 38, alignment: .trailing)
            }

            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(YGGlassTokens.wellBackground)
                    Capsule()
                        .fill(barColor)
                        .frame(width: max(traffic.totalBytes > 0 ? 4 : 0, geo.size.width * traffic.progressFraction))
                }
            }
            .frame(height: 5)
        }
        .help("本月下行 \(YGDisplay.bytes(Double(traffic.rxBytes))) · 上行 \(YGDisplay.bytes(Double(traffic.txBytes))) · 配额 \(YGDisplay.bytes(Double(traffic.monthlyQuotaBytes)))")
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
                Text("公司分配")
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

                let deviceTrafficText: String? = {
                    guard let mt = device.monthlyTraffic, mt.totalBytes > 0 else { return nil }
                    return "本月 " + YGDisplay.bytes(Double(mt.totalBytes))
                }()
                let metaParts: [String] = [
                    device.osVersion.flatMap { $0.isEmpty ? nil : $0 },
                    YGAuthClient.relativeTimeText(fromISO: device.lastSeenAt) + "活跃",
                    deviceTrafficText
                ].compactMap { $0 }

                Text(metaParts.joined(separator: " · "))
                    .font(.yg(10.5))
                    .monospacedDigit()
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }

            Spacer(minLength: 6)

            if let ip = device.tunnelIP?.trimmingCharacters(in: .whitespacesAndNewlines), !ip.isEmpty {
                Text(ip)
                    .font(.ygMono(11))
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
        .help(device.monthlyTraffic.map { mt in
            mt.totalBytes > 0
                ? "本月流量：\(YGDisplay.bytes(Double(mt.totalBytes)))（↓ \(YGDisplay.bytes(Double(mt.rxBytes))) · ↑ \(YGDisplay.bytes(Double(mt.txBytes)))）"
                : device.deviceName
        } ?? device.deviceName)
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

private struct YGAccountActionButtonStyle: ButtonStyle {
    @State private var hovering = false
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.ygTheme) private var ygTheme

    func makeBody(configuration: Configuration) -> some View {
        let shape = RoundedRectangle(cornerRadius: 7, style: .continuous)
        configuration.label
            .font(.yg(11.5, weight: .medium))
            .foregroundStyle(hovering ? ygTheme.accentInk : Color.primary)
            .padding(.horizontal, 9)
            .frame(height: 24)
            .background(
                shape
                    .fill(hovering ? ygTheme.accent.opacity(0.10) : YGGlassTokens.wellBackground)
                    .overlay(
                        shape.strokeBorder(
                            hovering ? ygTheme.accent.opacity(0.28) : YGGlassTokens.hairline,
                            lineWidth: 0.75
                        )
                    )
            )
            .contentShape(shape)
            .onHover { hovering = $0 }
            .opacity(isEnabled ? 1 : 0.45)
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

// MARK: - Edit Profile Sheet (Username + Built-in 30 Animal Avatars)

@MainActor
private struct YGEditProfileSheetView: View {
    let currentUsername: String
    let currentAvatarID: String
    let onSave: (String?, String?) async throws -> Void
    let onCancel: () -> Void

    @Environment(\.ygTheme) private var ygTheme
    @State private var username: String
    @State private var selectedAvatarID: String
    @State private var isSaving = false
    @State private var errorMessage: String?

    init(
        currentUsername: String,
        currentAvatarID: String,
        onSave: @escaping (String?, String?) async throws -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.currentUsername = currentUsername
        self.currentAvatarID = YGAvatarCatalog.normalizedID(currentAvatarID) ?? ""
        self.onSave = onSave
        self.onCancel = onCancel
        _username = State(initialValue: currentUsername)
        _selectedAvatarID = State(initialValue: YGAvatarCatalog.normalizedID(currentAvatarID) ?? "")
    }

    private var previewInitial: String {
        let trimmed = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let first = trimmed.first ?? currentUsername.first else { return "Y" }
        return String(first).uppercased()
    }

    private var trimmedUsername: String {
        username.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private var hasChanges: Bool {
        trimmedUsername != currentUsername || selectedAvatarID != currentAvatarID
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Text("编辑资料")
                    .font(.yg(14.5, weight: .semibold))
                Spacer()
                Button(action: onCancel) {
                    Image(systemName: "xmark")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 22, height: 22)
                        .background(Circle().fill(YGGlassTokens.wellBackground))
                }
                .buttonStyle(.plain)
                .keyboardShortcut(.cancelAction)
                .accessibilityLabel("关闭")
            }

            HStack(spacing: 12) {
                YGAvatarView(
                    avatarID: selectedAvatarID,
                    fallbackInitial: previewInitial,
                    size: 46
                )

                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("用户名")
                            .font(.yg(11.5, weight: .medium))
                            .foregroundStyle(.secondary)
                        Spacer()
                        Text("当前头像：\(YGAvatarCatalog.displayName(for: selectedAvatarID))")
                            .font(.yg(10.5))
                            .foregroundStyle(.tertiary)
                    }
                    TextField("输入新用户名", text: $username)
                        .textFieldStyle(.plain)
                        .font(.yg(13))
                        .padding(.horizontal, 10)
                        .frame(height: 30)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(YGAuthPalette.inputBackground)
                                .overlay(
                                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .strokeBorder(YGAuthPalette.inputBorder, lineWidth: 0.75)
                                )
                        )
                        .onChange(of: username) { _ in errorMessage = nil }
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("选择内置动物头像")
                        .font(.yg(12, weight: .semibold))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Text("共 30 款内置头像")
                        .font(.yg(10.5))
                        .foregroundStyle(.tertiary)
                }

                let columns = Array(repeating: GridItem(.flexible(minimum: 0), spacing: 8), count: 6)
                ScrollView(.vertical, showsIndicators: true) {
                    LazyVGrid(columns: columns, spacing: 8) {
                        defaultInitialTile
                        ForEach(YGAvatarCatalog.all) { item in
                            avatarTile(item)
                        }
                    }
                    .padding(4)
                }
                .frame(height: 176)
                .background(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .fill(YGGlassTokens.wellBackground.opacity(0.65))
                        .overlay(
                            RoundedRectangle(cornerRadius: 10, style: .continuous)
                                .strokeBorder(YGGlassTokens.hairlineSubtle, lineWidth: 0.75)
                        )
                )
            }

            if let errorMessage, !errorMessage.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.circle.fill")
                        .font(.system(size: 12))
                    Text(errorMessage)
                        .font(.yg(11.5))
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
                .foregroundStyle(YGPalette.destructive)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(YGAuthPalette.redSoft)
                )
            }

            HStack {
                Spacer()
                Button("取消", action: onCancel)
                    .buttonStyle(YGAccountActionButtonStyle())
                    .disabled(isSaving)

                Button {
                    submit()
                } label: {
                    HStack(spacing: 5) {
                        if isSaving {
                            ProgressView()
                                .controlSize(.mini)
                                .scaleEffect(0.75)
                        }
                        Text(isSaving ? "保存中…" : "保存资料")
                    }
                }
                .buttonStyle(YGProminentButtonStyle(compact: true))
                .disabled(isSaving || trimmedUsername.isEmpty || !hasChanges)
            }
        }
        .padding(16)
        .frame(width: 472)
        .modifier(YGSheetSurface())
    }

    private var defaultInitialTile: some View {
        let selected = selectedAvatarID.isEmpty
        return Button {
            selectedAvatarID = ""
            errorMessage = nil
        } label: {
            VStack(spacing: 3) {
                ZStack(alignment: .topTrailing) {
                    YGAvatarView(avatarID: nil, fallbackInitial: previewInitial, size: 38)
                        .padding(2)
                        .overlay(
                            Circle()
                                .strokeBorder(selected ? ygTheme.accent : Color.clear, lineWidth: 2)
                        )
                    if selected {
                        selectionCheckBadge
                    }
                }
                Text("默认")
                    .font(.yg(10, weight: selected ? .semibold : .regular))
                    .foregroundStyle(selected ? ygTheme.accentInk : .secondary)
                    .lineLimit(1)
            }
            .padding(.vertical, 4)
            .frame(maxWidth: .infinity)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(selected ? ygTheme.accent.opacity(0.11) : Color.clear)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("恢复默认首字母头像")
    }

    private func avatarTile(_ item: YGAvatarItem) -> some View {
        let selected = selectedAvatarID == item.id
        return Button {
            selectedAvatarID = item.id
            errorMessage = nil
        } label: {
            VStack(spacing: 3) {
                ZStack(alignment: .topTrailing) {
                    YGAvatarView(avatarID: item.id, fallbackInitial: previewInitial, size: 38)
                        .padding(2)
                        .overlay(
                            Circle()
                                .strokeBorder(selected ? ygTheme.accent : Color.clear, lineWidth: 2)
                        )
                    if selected {
                        selectionCheckBadge
                    }
                }
                Text(item.name)
                    .font(.yg(10, weight: selected ? .semibold : .regular))
                    .foregroundStyle(selected ? ygTheme.accentInk : .secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            .padding(.vertical, 4)
            .frame(maxWidth: .infinity)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(selected ? ygTheme.accent.opacity(0.11) : Color.clear)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help("\(item.name) (\(item.id))")
    }

    private var selectionCheckBadge: some View {
        Image(systemName: "checkmark.circle.fill")
            .font(.system(size: 12))
            .foregroundStyle(ygTheme.accent)
            .background(Circle().fill(Color.white).padding(1.5))
            .offset(x: 2, y: -1)
    }

    private func submit() {
        guard !isSaving else { return }
        let cleanName = trimmedUsername
        guard !cleanName.isEmpty else {
            errorMessage = "用户名不能为空。"
            return
        }
        let usernamePayload: String? = (cleanName != currentUsername) ? cleanName : nil
        let avatarPayload: String? = (selectedAvatarID != currentAvatarID) ? selectedAvatarID : nil
        guard usernamePayload != nil || avatarPayload != nil else {
            onCancel()
            return
        }

        isSaving = true
        errorMessage = nil
        Task { @MainActor in
            defer { isSaving = false }
            do {
                try await onSave(usernamePayload, avatarPayload)
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }
}

// MARK: - Change Password Sheet

@MainActor
private struct YGChangePasswordSheetView: View {
    let onSubmit: (String, String) async throws -> Void
    let onCancel: () -> Void

    @State private var currentPassword = ""
    @State private var newPassword = ""
    @State private var confirmPassword = ""
    @State private var showCurrent = false
    @State private var showNew = false
    @State private var showConfirm = false
    @State private var isSubmitting = false
    @State private var errorMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 11) {
            HStack(spacing: 8) {
                Text("修改密码")
                    .font(.yg(14.5, weight: .semibold))
                Spacer()
                Button(action: onCancel) {
                    Image(systemName: "xmark")
                        .font(.system(size: 10.5, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 22, height: 22)
                        .background(Circle().fill(YGGlassTokens.wellBackground))
                }
                .buttonStyle(.plain)
                .keyboardShortcut(.cancelAction)
                .accessibilityLabel("关闭")
            }

            Text("修改密码后本机将保持在线，该账号下其他已登录设备会自动下线。")
                .font(.yg(11.5))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            VStack(alignment: .leading, spacing: 9) {
                passwordField(title: "当前密码", placeholder: "输入当前登录密码", text: $currentPassword, revealed: $showCurrent)
                passwordField(title: "新密码（至少 6 位）", placeholder: "输入新密码", text: $newPassword, revealed: $showNew)
                passwordField(title: "确认新密码", placeholder: "再次输入新密码", text: $confirmPassword, revealed: $showConfirm)
            }

            if let errorMessage, !errorMessage.isEmpty {
                HStack(spacing: 6) {
                    Image(systemName: "exclamationmark.circle.fill")
                        .font(.system(size: 12))
                    Text(errorMessage)
                        .font(.yg(11.5))
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
                .foregroundStyle(YGPalette.destructive)
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(YGAuthPalette.redSoft)
                )
            }

            HStack {
                Spacer()
                Button("取消", action: onCancel)
                    .buttonStyle(YGAccountActionButtonStyle())
                    .disabled(isSubmitting)

                Button {
                    submit()
                } label: {
                    HStack(spacing: 5) {
                        if isSubmitting {
                            ProgressView()
                                .controlSize(.mini)
                                .scaleEffect(0.75)
                        }
                        Text(isSubmitting ? "提交中…" : "确认修改")
                    }
                }
                .buttonStyle(YGProminentButtonStyle(compact: true))
                .disabled(isSubmitting || currentPassword.isEmpty || newPassword.isEmpty || confirmPassword.isEmpty)
            }
            .padding(.top, 2)
        }
        .padding(16)
        .frame(width: 380)
        .modifier(YGSheetSurface())
    }

    private func passwordField(
        title: String,
        placeholder: String,
        text: Binding<String>,
        revealed: Binding<Bool>
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.yg(11.5, weight: .medium))
                .foregroundStyle(.secondary)
            HStack(spacing: 4) {
                Group {
                    if revealed.wrappedValue {
                        TextField(placeholder, text: text)
                    } else {
                        SecureField(placeholder, text: text)
                    }
                }
                .textFieldStyle(.plain)
                .font(.yg(13))
                .onChange(of: text.wrappedValue) { _ in errorMessage = nil }
                .onSubmit { submit() }

                Button {
                    revealed.wrappedValue.toggle()
                } label: {
                    Image(systemName: revealed.wrappedValue ? "eye.slash" : "eye")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .frame(width: 24, height: 24)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(revealed.wrappedValue ? "隐藏密码" : "显示密码")
                .accessibilityLabel(revealed.wrappedValue ? "隐藏密码" : "显示密码")
            }
            .padding(.leading, 10)
            .padding(.trailing, 4)
            .frame(height: 30)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(YGAuthPalette.inputBackground)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(YGAuthPalette.inputBorder, lineWidth: 0.75)
                    )
            )
        }
    }

    private func submit() {
        guard !isSubmitting else { return }
        guard !currentPassword.isEmpty else {
            errorMessage = "请输入当前密码。"
            return
        }
        guard newPassword.count >= 6 else {
            errorMessage = "新密码至少需要 6 位字符。"
            return
        }
        guard newPassword == confirmPassword else {
            errorMessage = "两次输入的新密码不一致，请核对。"
            return
        }
        guard newPassword != currentPassword else {
            errorMessage = "新密码不能与当前密码相同。"
            return
        }

        isSubmitting = true
        errorMessage = nil
        let cur = currentPassword
        let next = newPassword
        Task { @MainActor in
            defer { isSubmitting = false }
            do {
                try await onSubmit(cur, next)
            } catch let authError as YGAuthError {
                if case .invalidCredentials = authError {
                    errorMessage = "当前密码不正确，请核对后重试。"
                } else {
                    errorMessage = authError.localizedDescription
                }
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }
}

import AppKit
import SwiftUI

enum YGThemeColor: String, CaseIterable, Identifiable {
    case blue
    case graphite
    case teal
    case indigo
    case amber
    case rose

    var id: String { rawValue }

    var title: String {
        switch self {
        case .blue: return "海湾蓝"
        case .graphite: return "石墨灰"
        case .teal: return "青瓷绿"
        case .indigo: return "靛蓝紫"
        case .amber: return "琥珀橙"
        case .rose: return "绯霞红"
        }
    }

    private static let accentMap: [YGThemeColor: Color] = [
        .blue: YGPalette.adaptive(light: (0.00, 0.40, 0.84), dark: (0.23, 0.58, 1.00)),
        .graphite: YGPalette.adaptive(light: (0.15, 0.15, 0.17), dark: (0.89, 0.89, 0.91)),
        .teal: YGPalette.adaptive(light: (0.06, 0.46, 0.43), dark: (0.18, 0.83, 0.75)),
        .indigo: YGPalette.adaptive(light: (0.31, 0.27, 0.90), dark: (0.51, 0.55, 0.97)),
        .amber: YGPalette.adaptive(light: (0.76, 0.34, 0.04), dark: (0.98, 0.57, 0.24)),
        .rose: YGPalette.adaptive(light: (0.75, 0.07, 0.24), dark: (0.98, 0.44, 0.52)),
    ]

    private static let accentInkMap: [YGThemeColor: Color] = [
        .blue: YGPalette.adaptive(light: (0.00, 0.33, 0.72), dark: (0.42, 0.69, 1.00)),
        .graphite: YGPalette.adaptive(light: (0.09, 0.09, 0.11), dark: (0.96, 0.96, 0.96)),
        .teal: YGPalette.adaptive(light: (0.05, 0.39, 0.36), dark: (0.37, 0.92, 0.83)),
        .indigo: YGPalette.adaptive(light: (0.26, 0.22, 0.79), dark: (0.65, 0.71, 0.99)),
        .amber: YGPalette.adaptive(light: (0.60, 0.26, 0.02), dark: (0.99, 0.73, 0.45)),
        .rose: YGPalette.adaptive(light: (0.62, 0.07, 0.22), dark: (0.99, 0.64, 0.69)),
    ]

    private static let buttonTextMap: [YGThemeColor: Color] = [
        .blue: .white,
        .graphite: YGPalette.adaptive(light: (1.00, 1.00, 1.00), dark: (0.07, 0.09, 0.15)),
        .teal: .white,
        .indigo: .white,
        .amber: .white,
        .rose: .white,
    ]

    var accent: Color {
        Self.accentMap[self] ?? Self.accentMap[.blue] ?? .accentColor
    }

    /// High-contrast text/icon ink for selected states, keeping >= 4.5:1 on both light and dark glass.
    var accentInk: Color {
        Self.accentInkMap[self] ?? Self.accentInkMap[.blue] ?? .accentColor
    }

    var buttonText: Color {
        Self.buttonTextMap[self] ?? .white
    }

    var swatch: Color { accent }
}

enum YGAppearanceMode: String, CaseIterable, Identifiable {
    case system
    case light
    case dark

    var id: String { rawValue }

    var title: String {
        switch self {
        case .system: return "跟随系统"
        case .light: return "浅色"
        case .dark: return "深色"
        }
    }

    var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }
}

/// Sections inside the 设置 page. Shared by the main window and MenuApp for scroll targeting.
enum YGSettingsSection: String, CaseIterable, Identifiable {
    case general
    case proxy
    case advanced

    var id: String { rawValue }

    var title: String {
        switch self {
        case .general: return "通用"
        case .proxy: return "代理"
        case .advanced: return "高级"
        }
    }
}

/// App-level preferences stored in UserDefaults (not part of YGSettings routing config).
enum YGPreferenceKeys {
    /// Show "Y 115" latency text next to the menu bar icon. Default off.
    static let menuBarLatency = "ygShowLatencyInMenuBar"
    static let autoReconnect = "ygAutoReconnect"
    static let connectOnLaunch = "ygConnectOnLaunch"
}

enum YGThemeStore {
    static let colorKey = "ygThemeColor"
    static let appearanceKey = "ygAppearanceMode"
    static let selectionInkKey = "ygSelectionInk"

    static var currentColor: YGThemeColor {
        let raw = UserDefaults.standard.string(forKey: colorKey) ?? YGThemeColor.blue.rawValue
        return YGThemeColor(rawValue: raw) ?? .blue
    }

    static var currentAppearance: YGAppearanceMode {
        let raw = UserDefaults.standard.string(forKey: appearanceKey) ?? YGAppearanceMode.system.rawValue
        return YGAppearanceMode(rawValue: raw) ?? .system
    }

    @MainActor
    static func shouldApplyAppearance(to window: NSWindow) -> Bool {
        if window.level == .statusBar { return false }
        let className = NSStringFromClass(type(of: window))
        if className.contains("StatusBar") { return false }
        return true
    }

    @MainActor
    static func applyAppearance(_ mode: YGAppearanceMode) {
        guard let app = NSApp else { return }
        // Keep NSApp.appearance unset so the macOS menu bar template icon always adapts to the menu bar wallpaper.
        if app.appearance != nil {
            app.appearance = nil
        }
        let target: NSAppearance?
        switch mode {
        case .system: target = nil
        case .light: target = NSAppearance(named: .aqua)
        case .dark: target = NSAppearance(named: .darkAqua)
        }
        for window in app.windows where shouldApplyAppearance(to: window) {
            applyAppearance(target, to: window)
        }
    }

    @MainActor
    static func applyAppearance(_ mode: YGAppearanceMode, to window: NSWindow) {
        let target: NSAppearance?
        switch mode {
        case .system: target = nil
        case .light: target = NSAppearance(named: .aqua)
        case .dark: target = NSAppearance(named: .darkAqua)
        }
        applyAppearance(target, to: window)
    }

    @MainActor
    static func applyAppearance(_ target: NSAppearance?, to window: NSWindow) {
        guard shouldApplyAppearance(to: window) else { return }
        let changed = window.appearance?.name != target?.name
        if changed {
            window.appearance = target
        }
        if let contentView = window.contentView {
            if contentView.appearance != nil {
                contentView.appearance = nil
            }
            for subview in contentView.subviews where subview.appearance != nil {
                subview.appearance = nil
            }
            if changed {
                contentView.needsDisplay = true
            }
        }
        if let sheet = window.attachedSheet {
            applyAppearance(target, to: sheet)
        }
        if changed {
            window.viewsNeedDisplay = true
        }
    }
}

private struct YGThemeEnvironmentKey: EnvironmentKey {
    static let defaultValue: YGThemeColor = .blue
}

/// Color used for selected text/icons (sidebar row, segmented option, selected node name).
enum YGSelectionInk: String, CaseIterable, Identifiable {
    case accent
    case label

    var id: String { rawValue }
    var title: String { self == .accent ? "跟随强调色" : "与正文相同" }
}

private struct YGSelectedInkKey: EnvironmentKey {
    static let defaultValue: Color = YGThemeColor.blue.accentInk
}

extension EnvironmentValues {
    var ygTheme: YGThemeColor {
        get { self[YGThemeEnvironmentKey.self] }
        set { self[YGThemeEnvironmentKey.self] = newValue }
    }

    /// Use for any selected text or icon so the 主题 → 选中文字颜色 preference applies.
    var ygSelectedInk: Color {
        get { self[YGSelectedInkKey.self] }
        set { self[YGSelectedInkKey.self] = newValue }
    }
}

enum YGPalette {
    static var accent: Color { YGThemeStore.currentColor.accent }
    static var accentInk: Color { YGThemeStore.currentColor.accentInk }

    /// Semantic connection green & latency thresholds remain fixed across all color themes.
    static let connected = adaptive(light: (0.09, 0.48, 0.26), dark: (0.20, 0.83, 0.60))
    static let destructive = adaptive(light: (0.78, 0.16, 0.16), dark: (0.97, 0.44, 0.44))

    static func latency(_ milliseconds: Double?, timedOut: Bool = false) -> Color {
        if timedOut { return timeout }
        guard let milliseconds, milliseconds.isFinite, milliseconds >= 0 else { return .secondary }
        switch milliseconds.rounded(.toNearestOrEven) {
        case ...1000: return fast
        case ...2000: return moderate
        default: return verySlow
        }
    }

    private static let fast = adaptive(light: (0.08, 0.45, 0.26), dark: (0.30, 0.87, 0.56))
    private static let moderate = adaptive(light: (0.65, 0.33, 0.02), dark: (0.98, 0.75, 0.14))
    private static let verySlow = adaptive(light: (0.07, 0.08, 0.10), dark: (0.92, 0.93, 0.96))
    private static let timeout = adaptive(light: (0.78, 0.16, 0.16), dark: (0.97, 0.44, 0.44))

    static func adaptive(light: (CGFloat, CGFloat, CGFloat, CGFloat),
                         dark: (CGFloat, CGFloat, CGFloat, CGFloat)) -> Color {
        Color(nsColor: NSColor(name: nil) { appearance in
            let rgba = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? dark : light
            return NSColor(srgbRed: rgba.0, green: rgba.1, blue: rgba.2, alpha: rgba.3)
        })
    }

    static func adaptive(light: (CGFloat, CGFloat, CGFloat),
                         dark: (CGFloat, CGFloat, CGFloat)) -> Color {
        adaptive(light: (light.0, light.1, light.2, 1), dark: (dark.0, dark.1, dark.2, 1))
    }
}

private enum YGFontCache {
    struct Key: Hashable {
        let sizeBits: UInt64
        let weightRaw: UInt64
        let monospaced: Bool
    }

    private static let lock = NSLock()
    private static var storage: [Key: NSFont] = [:]
    private static let maxEntries = 512

    static func font(for key: Key, create: () -> NSFont) -> NSFont {
        lock.lock()
        if let cached = storage[key] {
            lock.unlock()
            return cached
        }
        lock.unlock()

        let built = create()

        lock.lock()
        if let existing = storage[key] {
            lock.unlock()
            return existing
        }
        if storage.count >= maxEntries {
            storage.removeAll(keepingCapacity: true)
        }
        storage[key] = built
        lock.unlock()
        return built
    }
}

extension NSFont {
    static func yg(_ size: CGFloat, weight: Font.Weight = .regular, monospaced: Bool = false) -> NSFont {
        let latin: String
        let nsWeight: NSFont.Weight
        switch weight {
        case .ultraLight:
            latin = monospaced ? "UbuntuMono-Regular" : "Ubuntu-Light"
            nsWeight = .ultraLight
        case .thin:
            latin = monospaced ? "UbuntuMono-Regular" : "Ubuntu-Light"
            nsWeight = .thin
        case .light:
            latin = monospaced ? "UbuntuMono-Regular" : "Ubuntu-Light"
            nsWeight = .light
        case .medium:
            latin = monospaced ? "UbuntuMono-Regular" : "Ubuntu-Medium"
            nsWeight = .medium
        case .semibold:
            latin = monospaced ? "UbuntuMono-Bold" : "Ubuntu-Bold"
            nsWeight = .semibold
        case .bold:
            latin = monospaced ? "UbuntuMono-Bold" : "Ubuntu-Bold"
            nsWeight = .bold
        case .heavy:
            latin = monospaced ? "UbuntuMono-Bold" : "Ubuntu-Bold"
            nsWeight = .heavy
        case .black:
            latin = monospaced ? "UbuntuMono-Bold" : "Ubuntu-Bold"
            nsWeight = .black
        default:
            latin = monospaced ? "UbuntuMono-Regular" : "Ubuntu-Regular"
            nsWeight = .regular
        }

        let key = YGFontCache.Key(
            sizeBits: Double(size).bitPattern,
            weightRaw: Double(nsWeight.rawValue).bitPattern,
            monospaced: monospaced
        )

        return YGFontCache.font(for: key) {
            let fallbackFont: NSFont = monospaced
                ? .monospacedSystemFont(ofSize: size, weight: nsWeight)
                : .systemFont(ofSize: size, weight: nsWeight)

            guard let ubuntuBase = NSFont(name: latin, size: size) else {
                return fallbackFont
            }
            // Prefer Ubuntu for Latin/digits and cascade directly to the macOS default system font for missing glyphs.
            let descriptor = ubuntuBase.fontDescriptor.addingAttributes([
                .cascadeList: [fallbackFont.fontDescriptor]
            ])
            return NSFont(descriptor: descriptor, size: size) ?? fallbackFont
        }
    }
}

extension Font {
    static func yg(_ size: CGFloat, weight: Weight = .regular) -> Font {
        Font(NSFont.yg(size, weight: weight))
    }

    static func ygMono(_ size: CGFloat, weight: Weight = .regular) -> Font {
        Font(NSFont.yg(size, weight: weight, monospaced: true))
    }
}

/// Unified Apple Fluid Interfaces motion curves.
enum YGMotion {
    static func pressRelease(reduced: Bool) -> Animation? {
        reduced ? nil : .spring(response: 0.30, dampingFraction: 1.0)
    }

    static func indicator(reduced: Bool) -> Animation? {
        reduced ? nil : .spring(response: 0.32, dampingFraction: 0.92)
    }

    static func layout(reduced: Bool) -> Animation? {
        reduced ? nil : .spring(response: 0.36, dampingFraction: 1.0)
    }

    static func pageSwitch(reduced: Bool) -> Animation? {
        reduced ? nil : .spring(response: 0.28, dampingFraction: 1.0)
    }

    static func hover(reduced: Bool) -> Animation? {
        reduced ? nil : .easeOut(duration: 0.14)
    }
}

enum YGGlassTokens {
    static let canvasBackground = YGPalette.adaptive(
        light: (0.955, 0.962, 0.975, 1.0),
        dark: (0.086, 0.098, 0.125, 1.0)
    )
    static let sidebarBackground = YGPalette.adaptive(
        light: (1.0, 1.0, 1.0, 0.72),
        dark: (0.133, 0.149, 0.188, 0.72)
    )
    static let sidebarMaterialTint = YGPalette.adaptive(
        light: (1.0, 1.0, 1.0, 0.42),
        dark: (0.110, 0.125, 0.160, 0.46)
    )
    static let sidebarOpaqueBackground = YGPalette.adaptive(
        light: (0.965, 0.970, 0.980, 1.0),
        dark: (0.118, 0.133, 0.169, 1.0)
    )
    static let cardBackground = YGPalette.adaptive(
        light: (1.0, 1.0, 1.0, 1.0),
        dark: (0.133, 0.149, 0.188, 1.0)
    )
    static let insetCardBackground = YGPalette.adaptive(
        light: (15.0 / 255.0, 23.0 / 255.0, 42.0 / 255.0, 0.038),
        dark: (1.0, 1.0, 1.0, 0.055)
    )
    static let insetCardHoverBackground = YGPalette.adaptive(
        light: (15.0 / 255.0, 23.0 / 255.0, 42.0 / 255.0, 0.068),
        dark: (1.0, 1.0, 1.0, 0.09)
    )
    static let wellBackground = YGPalette.adaptive(
        light: (0.059, 0.090, 0.165, 0.05),
        dark: (1.0, 1.0, 1.0, 0.07)
    )
    static let segmentedActiveBackground = YGPalette.adaptive(
        light: (1.0, 1.0, 1.0, 1.0),
        dark: (1.0, 1.0, 1.0, 0.14)
    )
    static let subbarBackground = YGPalette.adaptive(
        light: (0.059, 0.090, 0.165, 0.022),
        dark: (1.0, 1.0, 1.0, 0.03)
    )
    static let hairline = YGPalette.adaptive(
        light: (0.059, 0.090, 0.165, 0.085),
        dark: (1.0, 1.0, 1.0, 0.10)
    )
    static let hairlineSubtle = YGPalette.adaptive(
        light: (0.059, 0.090, 0.165, 0.06),
        dark: (1.0, 1.0, 1.0, 0.07)
    )
    static let specularHighlight = YGPalette.adaptive(
        light: (1.0, 1.0, 1.0, 0.90),
        dark: (1.0, 1.0, 1.0, 0.10)
    )
    static let windowRim = YGPalette.adaptive(
        light: (1.0, 1.0, 1.0, 0.72),
        dark: (1.0, 1.0, 1.0, 0.14)
    )
    static let logoInk = YGPalette.adaptive(
        light: (0.067, 0.094, 0.153),
        dark: (0.945, 0.961, 0.976)
    )
}

private struct YGSidebarVisualEffectView: NSViewRepresentable {
    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = .sidebar
        view.blendingMode = .behindWindow
        view.state = .followsWindowActiveState
        return view
    }

    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {
        if nsView.material != .sidebar {
            nsView.material = .sidebar
        }
        if nsView.blendingMode != .behindWindow {
            nsView.blendingMode = .behindWindow
        }
        if nsView.state != .followsWindowActiveState {
            nsView.state = .followsWindowActiveState
        }
    }
}

/// Native macOS translucent sidebar surface with automatic opaque fallback when Reduce Transparency is enabled.
struct YGSidebarMaterialBackground: View {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    var body: some View {
        if reduceTransparency {
            YGGlassTokens.sidebarOpaqueBackground
        } else {
            ZStack {
                YGSidebarVisualEffectView()
                YGGlassTokens.sidebarMaterialTint
            }
        }
    }
}

private struct InsideYGGlass: EnvironmentKey {
    static let defaultValue = false
}

private extension EnvironmentValues {
    var insideYGGlass: Bool {
        get { self[InsideYGGlass.self] }
        set { self[InsideYGGlass.self] = newValue }
    }
}

private struct WindowAppearanceSync: NSViewRepresentable {
    let mode: YGAppearanceMode

    final class Coordinator {
        var lastAppliedMode: YGAppearanceMode?
        weak var lastAppliedWindow: NSWindow?
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeNSView(context: Context) -> NSView { NSView() }

    func updateNSView(_ view: NSView, context: Context) {
        let mode = self.mode
        let coordinator = context.coordinator
        let modeChanged = coordinator.lastAppliedMode != mode
        let attachedWindow = view.window
        let windowNeedsSync = attachedWindow != nil && coordinator.lastAppliedWindow !== attachedWindow

        guard modeChanged || windowNeedsSync else { return }

        if modeChanged {
            coordinator.lastAppliedMode = mode
        }
        if let attachedWindow {
            coordinator.lastAppliedWindow = attachedWindow
        }

        DispatchQueue.main.async {
            if modeChanged {
                YGThemeStore.applyAppearance(mode)
            }
            if view.appearance != nil {
                view.appearance = nil
            }
            if let window = view.window {
                coordinator.lastAppliedWindow = window
                YGThemeStore.applyAppearance(mode, to: window)
            }
        }
    }
}

/// Apply theme, color scheme, accent tint, and the default text font across a window or popover.
struct YGWindowSurface: ViewModifier {
    var radius: CGFloat = 0
    @AppStorage(YGThemeStore.colorKey) private var themeRaw: String = YGThemeColor.blue.rawValue
    @AppStorage(YGThemeStore.appearanceKey) private var appearanceRaw: String = YGAppearanceMode.system.rawValue
    @AppStorage(YGThemeStore.selectionInkKey) private var selectionInkRaw: String = YGSelectionInk.accent.rawValue

    private var themeColor: YGThemeColor { YGThemeColor(rawValue: themeRaw) ?? .blue }
    private var appearanceMode: YGAppearanceMode { YGAppearanceMode(rawValue: appearanceRaw) ?? .system }

    func body(content: Content) -> some View {
        let outerShape = RoundedRectangle(cornerRadius: radius, style: .continuous)
        content
            .font(.yg(12.5))
            .background {
                ZStack {
                    WindowAppearanceSync(mode: appearanceMode)
                    YGGlassTokens.canvasBackground
                        .clipShape(outerShape)
                }
                .ignoresSafeArea()
                .allowsHitTesting(false)
                .accessibilityHidden(true)
            }
            .overlay {
                if radius > 0 {
                    outerShape
                        .strokeBorder(YGGlassTokens.hairline, lineWidth: 0.75)
                        .overlay(
                            outerShape
                                .inset(by: 0.75)
                                .strokeBorder(YGGlassTokens.windowRim, lineWidth: 0.75)
                        )
                        .allowsHitTesting(false)
                        .accessibilityHidden(true)
                }
            }
            .tint(themeColor.accent)
            .environment(\.ygTheme, themeColor)
            .environment(\.ygSelectedInk, selectionInkRaw == YGSelectionInk.label.rawValue ? Color.primary : themeColor.accentInk)
            .onAppear { YGThemeStore.applyAppearance(appearanceMode) }
            .onChange(of: appearanceRaw) { _ in YGThemeStore.applyAppearance(appearanceMode) }
    }
}

struct YGCard: ViewModifier {
    var radius: CGFloat = 10
    var selected: Bool = false

    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.insideYGGlass) private var nested
    @Environment(\.ygTheme) private var ygTheme

    func body(content: Content) -> some View {
        let resolvedRadius = nested ? max(4, radius - 4) : radius
        let shape = RoundedRectangle(cornerRadius: resolvedRadius, style: .continuous)
        let borderColor: Color = {
            if contrast == .increased {
                return Color.primary.opacity(selected ? 0.85 : 0.45)
            }
            return selected ? ygTheme.accent.opacity(0.45) : YGGlassTokens.hairline
        }()

        content
            .background {
                if selected {
                    shape.fill(
                        LinearGradient(
                            colors: [ygTheme.accent.opacity(0.12), ygTheme.accent.opacity(0.05)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    )
                    .background(YGGlassTokens.cardBackground, in: shape)
                } else {
                    shape.fill(YGGlassTokens.cardBackground)
                }
            }
            .environment(\.insideYGGlass, true)
            .overlay {
                shape.strokeBorder(
                    borderColor,
                    lineWidth: contrast == .increased ? 1.1 : (selected ? 1.0 : 0.75)
                )
                .allowsHitTesting(false)
                .accessibilityHidden(true)
            }
    }
}

struct YGSheetSurface: ViewModifier {
    func body(content: Content) -> some View {
        if #available(macOS 13.3, *) {
            content.modifier(YGWindowSurface()).presentationBackground(.clear)
        } else {
            content.modifier(YGWindowSurface())
        }
    }
}

/// Custom macOS switch that always honors `ygTheme.accent` (AppKit `NSSwitch` ignores SwiftUI `.tint`).
struct YGSwitchStyle: ToggleStyle {
    enum Size { case small, large }
    var size: Size = .small

    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hovering = false

    private var toggleAnimation: Animation? {
        reduceMotion ? nil : .spring(response: 0.28, dampingFraction: 0.88)
    }

    func makeBody(configuration: Configuration) -> some View {
        let width: CGFloat = size == .large ? 40 : 30
        let height: CGFloat = size == .large ? 23 : 17
        let knob: CGFloat = size == .large ? 19 : 13
        let inset: CGFloat = 2
        let on = configuration.isOn
        let offTrack = colorScheme == .dark
            ? Color.white.opacity(hovering ? 0.23 : 0.18)
            : Color.black.opacity(hovering ? 0.18 : 0.14)
        let knobFill: Color = on ? ygTheme.buttonText : .white

        Button {
            if let animation = toggleAnimation {
                withAnimation(animation) {
                    configuration.isOn.toggle()
                }
            } else {
                configuration.isOn.toggle()
            }
        } label: {
            ZStack(alignment: on ? .trailing : .leading) {
                Capsule()
                    .fill(on ? ygTheme.accent : offTrack)
                    .overlay(
                        Capsule()
                            .strokeBorder(on ? Color.black.opacity(0.08) : YGGlassTokens.hairline, lineWidth: 0.5)
                    )
                Circle()
                    .fill(knobFill)
                    .frame(width: knob, height: knob)
                    .shadow(color: .black.opacity(0.16), radius: 1.5, y: 0.8)
                    .padding(inset)
            }
            .frame(width: width, height: height)
            .contentShape(Capsule())
            .animation(toggleAnimation, value: on)
            .animation(YGMotion.hover(reduced: reduceMotion), value: hovering)
        }
        .buttonStyle(YGSelectableCardButtonStyle(scale: 0.95))
        .onHover { hovering = $0 }
        .opacity(isEnabled ? 1 : 0.45)
        .accessibilityAddTraits(.isButton)
        .accessibilityValue(on ? "已开启" : "已关闭")
    }
}

/// Accent-tinted primary action button that honors `ygTheme.accent` and the app font.
struct YGProminentButtonStyle: ButtonStyle {
    var compact: Bool = false

    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let radius: CGFloat = compact ? 6 : 8
        let pressed = isEnabled && configuration.isPressed
        configuration.label
            .font(.yg(compact ? 12 : 12.5, weight: .medium))
            .foregroundStyle(ygTheme.buttonText)
            .padding(.horizontal, compact ? 12 : 16)
            .frame(height: compact ? 24 : 28)
            .background(
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .fill(ygTheme.accent)
                    .overlay(
                        RoundedRectangle(cornerRadius: radius, style: .continuous)
                            .fill(Color.black.opacity(pressed ? 0.14 : (hovering ? 0.06 : 0)))
                    )
            )
            .scaleEffect(pressed && !reduceMotion ? 0.97 : 1)
            .animation(YGMotion.hover(reduced: reduceMotion), value: hovering)
            .animation(pressed ? nil : YGMotion.pressRelease(reduced: reduceMotion), value: pressed)
            .onHover { hovering = $0 }
            .opacity(isEnabled ? 1 : 0.45)
    }
}

/// Subtle neutral hover & press style for sidebar rows.
struct YGSidebarRowStyle: ButtonStyle {
    let selected: Bool
    let accent: Color

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let pressed = configuration.isPressed
        let fill: Color = {
            if selected { return accent.opacity(pressed ? 0.16 : 0.12) }
            if pressed { return YGGlassTokens.wellBackground.opacity(1.5) }
            if hovering { return YGGlassTokens.wellBackground }
            return Color.clear
        }()
        configuration.label
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(fill)
            )
            .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
            .scaleEffect(pressed && !reduceMotion ? 0.985 : 1)
            .animation(YGMotion.hover(reduced: reduceMotion), value: hovering)
            .animation(pressed ? nil : YGMotion.pressRelease(reduced: reduceMotion), value: pressed)
            .onHover { hovering = $0 }
    }
}

/// Subtle hover & press feedback for toolbar capsule buttons (refresh, measure, add, copy).
struct YGCapsuleButtonStyle: ButtonStyle {
    var circular: Bool = false

    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var hovering = false

    func makeBody(configuration: Configuration) -> some View {
        let pressed = isEnabled && configuration.isPressed
        let fill: Color = {
            guard isEnabled else { return .clear }
            if pressed { return YGGlassTokens.wellBackground.opacity(1.4) }
            if hovering { return YGGlassTokens.wellBackground.opacity(0.85) }
            return .clear
        }()
        configuration.label
            .background {
                if circular {
                    Circle().fill(fill)
                } else {
                    Capsule().fill(fill)
                }
            }
            .scaleEffect(pressed && !reduceMotion ? 0.97 : 1)
            .animation(YGMotion.hover(reduced: reduceMotion), value: hovering)
            .animation(pressed ? nil : YGMotion.pressRelease(reduced: reduceMotion), value: pressed)
            .onHover { hovering = $0 }
            .opacity(isEnabled ? 1 : 0.45)
    }
}

/// Reusable press-scale button style for selectable cards & tiles with immediate pointer-down compression
/// and critically damped spring release.
struct YGSelectableCardButtonStyle: ButtonStyle {
    let scale: CGFloat

    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(scale: CGFloat = 0.985) {
        self.scale = scale
    }

    func makeBody(configuration: Configuration) -> some View {
        let pressed = isEnabled && configuration.isPressed
        configuration.label
            .scaleEffect(pressed && !reduceMotion ? scale : 1)
            .animation(pressed ? nil : YGMotion.pressRelease(reduced: reduceMotion), value: pressed)
    }
}

/// Shared NSView anchor & target for native `NSMenu` popups styled with SwiftUI.
final class YGMenuItemTarget: NSObject {
    let onSelect: (Any) -> Void
    init(onSelect: @escaping (Any) -> Void) { self.onSelect = onSelect }

    @objc func pick(_ sender: NSMenuItem) {
        if let value = sender.representedObject {
            onSelect(value)
        }
    }
}

struct YGMenuAnchorRepresentable: NSViewRepresentable {
    @Binding var anchorView: NSView?

    final class FlippedAnchorView: NSView {
        override var isFlipped: Bool { true }
    }

    func makeNSView(context: Context) -> NSView {
        let view = FlippedAnchorView()
        DispatchQueue.main.async { anchorView = view }
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        if anchorView !== nsView {
            DispatchQueue.main.async { anchorView = nsView }
        }
    }
}

/// Native dropdown with the app font and a themed selection indicator.
struct YGMenuPicker<Option, ID: Hashable>: View {
    let options: [Option]
    @Binding var selection: ID
    let id: KeyPath<Option, ID>
    let title: (Option) -> String
    var expandWidth: Bool = false

    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.isEnabled) private var isEnabled
    @State private var anchorView: NSView?
    @State private var hovering = false

    private var selectedTitle: String {
        if let match = options.first(where: { $0[keyPath: id] == selection }) {
            return title(match)
        }
        return "—"
    }

    var body: some View {
        Button(action: openMenu) {
            HStack(spacing: 6) {
                Text(selectedTitle)
                    .font(.yg(12.5))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                if expandWidth { Spacer(minLength: 4) }
                Image(systemName: "chevron.up.chevron.down")
                    .font(.system(size: 9, weight: .semibold))
                    .foregroundStyle(ygTheme.accentInk)
                    .frame(width: 16, height: 16)
                    .background(
                        RoundedRectangle(cornerRadius: 4, style: .continuous)
                            .fill(ygTheme.accent.opacity(0.12))
                    )
            }
            .padding(.leading, 10)
            .padding(.trailing, 4)
            .frame(height: 26)
            .frame(maxWidth: expandWidth ? .infinity : nil, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(hovering ? YGGlassTokens.wellBackground : YGGlassTokens.subbarBackground)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(YGGlassTokens.hairline, lineWidth: 0.75)
                    )
            )
            .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
        .buttonStyle(.plain)
        .background(YGMenuAnchorRepresentable(anchorView: $anchorView))
        .onHover { hovering = $0 }
        .opacity(isEnabled ? 1 : 0.45)
    }

    private func openMenu() {
        guard let anchor = anchorView else { return }
        let menu = NSMenu()
        menu.font = .yg(NSFont.menuFont(ofSize: 0).pointSize)
        menu.autoenablesItems = false
        let target = YGMenuItemTarget { obj in
            if let picked = obj as? ID {
                selection = picked
            }
        }
        for option in options {
            let optionID = option[keyPath: id]
            let item = NSMenuItem(title: title(option), action: #selector(YGMenuItemTarget.pick(_:)), keyEquivalent: "")
            item.target = target
            item.representedObject = optionID
            item.state = optionID == selection ? .on : .off
            menu.addItem(item)
        }
        withExtendedLifetime(target) {
            _ = menu.popUp(positioning: nil, at: NSPoint(x: 0, y: anchor.bounds.height + 4), in: anchor)
        }
    }
}

struct YGThemeSettingsView: View {
    @AppStorage(YGThemeStore.colorKey) private var colorRaw: String = YGThemeColor.blue.rawValue
    @AppStorage(YGThemeStore.appearanceKey) private var appearanceRaw: String = YGAppearanceMode.system.rawValue
    @AppStorage(YGThemeStore.selectionInkKey) private var selectionInkRaw: String = YGSelectionInk.accent.rawValue
    @Environment(\.ygTheme) private var ygTheme

    private var appearanceMode: YGAppearanceMode { YGAppearanceMode(rawValue: appearanceRaw) ?? .system }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center) {
                Text("外观")
                Spacer(minLength: 12)
                HStack(spacing: 16) {
                    ForEach(YGAppearanceMode.allCases) { mode in
                        appearanceOption(mode)
                    }
                }
            }
            .padding(.horizontal, 12)
            .frame(minHeight: 92)

            divider

            HStack(spacing: 10) {
                Text("强调色")
                Spacer(minLength: 12)
                ForEach(YGThemeColor.allCases) { item in
                    let selected = item == ygTheme
                    Button { colorRaw = item.rawValue } label: {
                        Circle()
                            .fill(item.swatch)
                            .frame(width: 18, height: 18)
                            .overlay(Circle().strokeBorder(Color.black.opacity(0.18), lineWidth: 0.5))
                            .overlay(Circle().fill(item.buttonText).frame(width: 6, height: 6).opacity(selected ? 1 : 0))
                            .contentShape(Circle())
                    }
                    .buttonStyle(YGSelectableCardButtonStyle(scale: 0.92))
                    .help(item.title)
                    .accessibilityLabel(item.title)
                    .accessibilityAddTraits(selected ? .isSelected : [])
                }
                Text(ygTheme.title)
                    .font(.yg(11.5))
                    .foregroundStyle(.secondary)
                    .frame(width: 46, alignment: .leading)
            }
            .padding(.horizontal, 12)
            .frame(minHeight: 42)

            divider

            HStack {
                Text("选中文字颜色")
                Spacer(minLength: 12)
                YGMenuPicker(
                    options: YGSelectionInk.allCases,
                    selection: $selectionInkRaw,
                    id: \.rawValue,
                    title: \.title
                )
            }
            .padding(.horizontal, 12)
            .frame(minHeight: 42)
        }
        .font(.yg(13))
        .modifier(YGCard(radius: 12))
    }

    private var divider: some View {
        Rectangle().fill(YGGlassTokens.hairline).frame(height: 1).padding(.horizontal, 12)
    }

    private func appearanceOption(_ mode: YGAppearanceMode) -> some View {
        let selected = appearanceMode == mode
        return Button {
            appearanceRaw = mode.rawValue
            YGThemeStore.applyAppearance(mode)
        } label: {
            VStack(spacing: 8) {
                AppearanceThumb(mode: mode)
                    .frame(width: 70, height: 46)
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).strokeBorder(Color.black.opacity(0.18), lineWidth: 0.5))
                    .padding(3)
                    .overlay(RoundedRectangle(cornerRadius: 11, style: .continuous).strokeBorder(ygTheme.accent, lineWidth: 2.5).opacity(selected ? 1 : 0))
                Text(mode == .system ? "自动" : mode.title)
                    .font(.yg(11.5, weight: selected ? .semibold : .regular))
                    .foregroundStyle(selected ? Color.primary : Color.secondary)
            }
        }
        .buttonStyle(YGSelectableCardButtonStyle(scale: 0.97))
        .accessibilityLabel(mode.title)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

/// Miniature window used by the 外观 picker, drawn in code so it follows no external asset.
private struct AppearanceThumb: View {
    let mode: YGAppearanceMode

    var body: some View {
        GeometryReader { geo in
            ZStack(alignment: .topLeading) {
                switch mode {
                case .light: half(dark: false)
                case .dark: half(dark: true)
                case .system:
                    half(dark: false)
                    half(dark: true).mask(DiagonalHalf())
                }
            }
            .frame(width: geo.size.width, height: geo.size.height)
        }
    }

    private func half(dark: Bool) -> some View {
        ZStack(alignment: .topLeading) {
            LinearGradient(colors: dark ? [Color(red: 0.11, green: 0.17, blue: 0.30), Color(red: 0.05, green: 0.08, blue: 0.15)]
                                        : [Color(red: 0.66, green: 0.80, blue: 0.92), Color(red: 0.86, green: 0.91, blue: 0.96)],
                           startPoint: .topLeading, endPoint: .bottomTrailing)
            HStack(spacing: 0) {
                (dark ? Color(red: 0.16, green: 0.18, blue: 0.21) : Color(red: 0.93, green: 0.95, blue: 0.97)).frame(width: 14)
                (dark ? Color(red: 0.11, green: 0.11, blue: 0.13) : Color.white)
            }
            .clipShape(UnevenRoundedTop(radius: 4))
            .padding(.top, 8).padding(.horizontal, 9)
        }
    }
}

private struct DiagonalHalf: Shape {
    func path(in rect: CGRect) -> Path {
        var p = Path()
        p.move(to: CGPoint(x: rect.maxX, y: rect.minY))
        p.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY))
        p.addLine(to: CGPoint(x: rect.minX, y: rect.maxY))
        p.closeSubpath()
        return p
    }
}

/// Rounded top corners only (macOS 13 has no UnevenRoundedRectangle).
private struct UnevenRoundedTop: Shape {
    let radius: CGFloat
    func path(in rect: CGRect) -> Path {
        var p = Path()
        p.move(to: CGPoint(x: rect.minX, y: rect.maxY))
        p.addLine(to: CGPoint(x: rect.minX, y: rect.minY + radius))
        p.addQuadCurve(to: CGPoint(x: rect.minX + radius, y: rect.minY), control: CGPoint(x: rect.minX, y: rect.minY))
        p.addLine(to: CGPoint(x: rect.maxX - radius, y: rect.minY))
        p.addQuadCurve(to: CGPoint(x: rect.maxX, y: rect.minY + radius), control: CGPoint(x: rect.maxX, y: rect.minY))
        p.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY))
        p.closeSubpath()
        return p
    }
}

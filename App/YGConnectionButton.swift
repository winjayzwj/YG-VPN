import SwiftUI

private extension VPNPanelState {
    /// Busy-phase glyph; nil when idle or connected.
    var connectionSymbol: String? {
        switch phase {
        case .idle, .connected: return nil
        case .preparing: return "hourglass"
        case .disconnecting: return "power"
        case .retrying, .recovering: return "arrow.clockwise"
        case .connecting: return switchingID == nil ? "bolt.horizontal" : "arrow.left.arrow.right"
        case .handshake: return "antenna.radiowaves.left.and.right"
        case .checkingExit: return "globe"
        }
    }

    var connectionActionTitle: String {
        if switchingID != nil { return "取消并断开" }
        switch phase {
        case .idle: return "连接 VPN"
        case .preparing, .disconnecting: return "请稍候"
        case .retrying: return "取消重连"
        case .connecting, .handshake, .checkingExit: return "取消连接"
        case .recovering, .connected: return "断开连接"
        }
    }
}

/// 40pt round power control for the popover's first module. Click only; never bound to Return.
struct YGPowerButton: View {
    let state: VPNPanelState
    let action: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.ygTheme) private var ygTheme
    @State private var hovering = false

    var body: some View {
        let symbol = state.connectionSymbol
        let busy = symbol != nil
        let motion = YGMotion.pressRelease(reduced: reduceMotion)
        let reveal: AnyTransition = reduceMotion ? .identity : .scale(scale: 0.72).combined(with: .opacity)

        Button(action: action) {
            ZStack {
                if busy {
                    ConnectionOrbit(switching: state.switchingID != nil, reversing: symbol == "power", accent: ygTheme.accent)
                        .padding(3)
                        .transition(reveal)
                }
                Image(systemName: symbol ?? "power")
                    .font(.system(size: busy ? 13 : 16, weight: .semibold))
                    .foregroundStyle(state.isConnected ? ygTheme.buttonText : (busy ? ygTheme.accentInk : Color.primary))
                    .id(symbol)
                    .transition(reveal)
            }
            .frame(width: 40, height: 40)
            .contentShape(Circle())
            .animation(motion, value: symbol)
        }
        .buttonStyle(PowerStyle(connected: state.isConnected, hovering: hovering, theme: ygTheme))
        .disabled(!state.canToggle)
        .onHover { hovering = $0 }
        .accessibilityLabel(Text(state.connectionActionTitle))
        .accessibilityValue(Text(state.publicStatus))
        .help(state.connectionActionTitle)
    }
}

private struct PowerStyle: ButtonStyle {
    let connected: Bool
    let hovering: Bool
    let theme: YGThemeColor

    @Environment(\.isEnabled) private var enabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorSchemeContrast) private var contrast

    private struct VisualState: Equatable {
        let connected: Bool
        let highlighted: Bool
        let pressed: Bool
    }

    func makeBody(configuration: Configuration) -> some View {
        let pressed = enabled && configuration.isPressed
        let highlighted = enabled && hovering
        let visualState = VisualState(connected: connected, highlighted: highlighted, pressed: pressed)
        let circle = Circle()
        configuration.label
            .background {
                if connected {
                    circle.fill(theme.accent)
                        .shadow(color: .black.opacity(0.2), radius: 1.5, y: 1)
                } else {
                    circle.fill(YGGlassTokens.cardBackground)
                        .overlay(circle.fill(YGGlassTokens.wellBackground))
                }
            }
            .overlay {
                circle.fill(pressed ? Color.black.opacity(0.12) : Color.primary.opacity(highlighted ? 0.05 : 0))
                circle.inset(by: 0.5)
                    .strokeBorder(connected ? Color.white.opacity(0.24) : YGGlassTokens.specularHighlight, lineWidth: 0.75)
                    .mask(LinearGradient(colors: [.white, .clear], startPoint: .top, endPoint: .center))
                circle.strokeBorder(contrast == .increased ? Color.primary : (connected ? Color.black.opacity(0.12) : YGGlassTokens.hairline),
                                    lineWidth: contrast == .increased ? 1.4 : 0.75)
            }
            .scaleEffect(pressed && !reduceMotion ? 0.95 : 1)
            .opacity(enabled ? 1 : 0.6)
            .animation(pressed ? nil : YGMotion.pressRelease(reduced: reduceMotion), value: visualState)
    }
}

struct YGConnectionButton: View {
    let state: VPNPanelState
    let compact: Bool
    let action: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.ygTheme) private var ygTheme
    @State private var hovering = false

    private var symbol: String? { state.connectionSymbol }
    private var actionTitle: String { state.connectionActionTitle }

    var body: some View {
        let prominent = state.phase == .idle
        let radius: CGFloat = compact ? 7 : 9
        let markColor: Color = {
            if prominent { return ygTheme.buttonText }
            if state.isConnected && hovering { return YGPalette.destructive }
            if state.isConnected { return .primary }
            return ygTheme.accentInk
        }()

        Button(action: action) {
            HStack(spacing: 6) {
                ConnectionMark(
                    connected: state.isConnected,
                    symbol: symbol,
                    switching: state.switchingID != nil,
                    prominent: prominent,
                    accent: ygTheme.accent,
                    ink: markColor
                )
                .frame(width: compact ? 15 : 18, height: compact ? 15 : 18)

                Text(actionTitle)
                    .font(.yg(compact ? 12 : 12.5, weight: .medium))
                    .fixedSize()
                    .contentTransition(.opacity)
            }
            .padding(.horizontal, compact ? 10 : 12)
            .frame(maxWidth: compact ? nil : .infinity, minHeight: compact ? 28 : 34)
            .contentShape(RoundedRectangle(cornerRadius: radius, style: .continuous))
            .animation(reduceMotion ? nil : .easeInOut(duration: 0.16), value: actionTitle)
        }
        .buttonStyle(
            ConnectionStyle(
                prominent: prominent,
                connected: state.isConnected,
                compact: compact,
                hovering: hovering,
                radius: radius,
                theme: ygTheme
            )
        )
        .disabled(!state.canToggle)
        .onHover { hovering = $0 }
        .accessibilityLabel(Text(actionTitle))
        .accessibilityValue(Text(state.publicStatus))
        .help(actionTitle)
    }
}

private struct ConnectionStyle: ButtonStyle {
    let prominent: Bool
    let connected: Bool
    let compact: Bool
    let hovering: Bool
    let radius: CGFloat
    let theme: YGThemeColor

    @Environment(\.isEnabled) private var enabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast

    private struct VisualState: Equatable {
        let prominent: Bool
        let connected: Bool
        let highlighted: Bool
        let pressed: Bool
    }

    func makeBody(configuration: Configuration) -> some View {
        let pressed = enabled && configuration.isPressed
        let highlighted = enabled && hovering
        let destructiveHover = highlighted && !prominent && connected
        let visualState = VisualState(
            prominent: prominent,
            connected: connected,
            highlighted: highlighted,
            pressed: pressed
        )
        let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)

        let ink: Color = {
            if prominent { return theme.buttonText }
            if destructiveHover { return YGPalette.destructive }
            return .primary
        }()

        let edge: Color = {
            if contrast == .increased { return .primary }
            if prominent { return Color.black.opacity(0.16) }
            if destructiveHover { return YGPalette.destructive.opacity(0.32) }
            return YGGlassTokens.hairline
        }()

        configuration.label
            .foregroundStyle(ink)
            .modifier(
                ConnectionSurface(
                    prominent: prominent,
                    destructiveHover: destructiveHover,
                    opaque: reduceTransparency,
                    shape: shape,
                    theme: theme
                )
            )
            .overlay {
                shape.fill(pressed ? Color.black.opacity(0.10) : Color.primary.opacity(highlighted && !destructiveHover ? 0.03 : 0))
                if prominent {
                    shape.inset(by: 0.5)
                        .strokeBorder(Color.white.opacity(0.24), lineWidth: 0.75)
                        .mask(LinearGradient(colors: [.white, .clear], startPoint: .top, endPoint: .center))
                } else {
                    shape.inset(by: 0.5)
                        .strokeBorder(YGGlassTokens.specularHighlight, lineWidth: 0.75)
                        .mask(LinearGradient(colors: [.white, .clear], startPoint: .top, endPoint: .center))
                }
                shape.strokeBorder(edge, lineWidth: contrast == .increased ? 1.4 : 0.8)
            }
            .scaleEffect(pressed && !reduceMotion ? (compact ? 0.97 : 0.985) : 1)
            .opacity(enabled || !prominent ? 1 : 0.62)
            .animation(pressed ? nil : YGMotion.pressRelease(reduced: reduceMotion), value: visualState)
    }
}

private struct ConnectionSurface: ViewModifier {
    let prominent: Bool
    let destructiveHover: Bool
    let opaque: Bool
    let shape: RoundedRectangle
    let theme: YGThemeColor

    func body(content: Content) -> some View {
        if prominent {
            content.background(theme.accent, in: shape)
        } else if destructiveHover {
            content.background(YGPalette.destructive.opacity(0.08), in: shape)
                .background(YGGlassTokens.cardBackground, in: shape)
        } else if opaque {
            content.background(YGGlassTokens.cardBackground, in: shape)
        } else {
            content.background(YGGlassTokens.cardBackground, in: shape)
        }
    }
}

private struct ConnectionMark: View {
    let connected: Bool
    let symbol: String?
    let switching: Bool
    let prominent: Bool
    let accent: Color
    let ink: Color

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var confirming = false

    private struct MarkState: Equatable {
        let symbol: String?
        let connected: Bool
        let confirming: Bool
    }

    var body: some View {
        let motion = YGMotion.pressRelease(reduced: reduceMotion)
        let reveal: AnyTransition = reduceMotion ? .identity : .scale(scale: 0.72).combined(with: .opacity)
        let busy = symbol != nil
        let markState = MarkState(symbol: symbol, connected: connected, confirming: confirming)

        ZStack {
            if busy {
                ConnectionOrbit(switching: switching, reversing: symbol == "power", accent: accent)
                    .transition(reveal)
            }
            Image(systemName: symbol ?? "power")
                .font(.system(size: busy ? 10 : 12.5, weight: .semibold))
                .foregroundStyle(ink)
                .id(symbol)
                .transition(reveal)
                .scaleEffect(connected && confirming ? 0.5 : 1)
                .opacity(connected && confirming ? 0 : 1)

            GeometryReader { geometry in
                let size = geometry.size.width
                Path { path in
                    path.move(to: CGPoint(x: size * 0.24, y: size * 0.52))
                    path.addLine(to: CGPoint(x: size * 0.43, y: size * 0.70))
                    path.addLine(to: CGPoint(x: size * 0.76, y: size * 0.32))
                }
                .trim(from: 0, to: confirming ? 1 : 0)
                .stroke(YGPalette.connected, style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
            }
            .opacity(connected && confirming ? 1 : 0)
        }
        .animation(motion, value: markState)
        .onChange(of: connected) { newValue in
            confirming = newValue && !reduceMotion
        }
        .task(id: confirming) {
            guard confirming else { return }
            do {
                try await Task.sleep(for: .milliseconds(700))
                confirming = false
            } catch { }
        }
        .accessibilityHidden(true)
    }
}

private struct ConnectionOrbit: View {
    let switching: Bool
    let reversing: Bool
    let accent: Color
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Group {
            if reduceMotion {
                arcs
            } else {
                TimelineView(.animation) { tick in
                    let turns = tick.date.timeIntervalSinceReferenceDate / 1.05
                    arcs.rotationEffect(.degrees(turns.truncatingRemainder(dividingBy: 1) * 360))
                }
            }
        }
        .scaleEffect(x: reversing ? -1 : 1, y: 1)
    }

    private var arcs: some View {
        let arc = Circle().trim(from: 0, to: switching ? 0.32 : 0.62)
            .stroke(AngularGradient(colors: [.clear, accent], center: .center,
                                    startAngle: .degrees(0), endAngle: .degrees(switching ? 115 : 223)),
                    style: StrokeStyle(lineWidth: 1.8, lineCap: .round))
        return ZStack {
            arc
            if switching { arc.rotationEffect(.degrees(180)) }
        }
    }
}

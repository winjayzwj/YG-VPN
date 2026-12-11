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

/// 76pt Aurora Horizon primary orb button with rotating electric blue-violet halo and success ripple burst.
struct YGAuroraConnectOrb: View {
    let state: VPNPanelState
    let action: () -> Void

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.controlActiveState) private var controlActiveState
    @Environment(\.ygAnimationsPaused) private var ygAnimationsPaused
    @State private var hovering = false
    @State private var confirming = false
    @State private var burstPhase1 = false
    @State private var burstPhase2 = false
    @State private var successGeneration = 0

    var body: some View {
        let symbol = state.connectionSymbol
        let busy = symbol != nil
        let connected = state.isConnected
        let motion = YGMotion.pressRelease(reduced: reduceMotion)
        let reveal: AnyTransition = reduceMotion ? .identity : .scale(scale: 0.72).combined(with: .opacity)

        ZStack {
            // 1. Outward dual electric ripples fired on connection success
            if !reduceMotion {
                Circle()
                    .strokeBorder(
                        LinearGradient(
                            colors: [YGThemeColor.auroraIce, YGThemeColor.auroraLavender, YGThemeColor.auroraViolet],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        ),
                        lineWidth: burstPhase1 ? 1.0 : 2.6
                    )
                    .frame(width: 78, height: 78)
                    .scaleEffect(burstPhase1 ? 1.50 : 0.96)
                    .opacity(burstPhase1 ? 0.0 : (confirming ? 0.88 : 0.0))
                    .allowsHitTesting(false)

                Circle()
                    .strokeBorder(
                        LinearGradient(
                            colors: [YGThemeColor.auroraRoyal, YGThemeColor.auroraIce, YGThemeColor.auroraViolet],
                            startPoint: .bottomLeading,
                            endPoint: .topTrailing
                        ),
                        lineWidth: burstPhase2 ? 0.8 : 2.0
                    )
                    .frame(width: 78, height: 78)
                    .scaleEffect(burstPhase2 ? 1.66 : 0.98)
                    .opacity(burstPhase2 ? 0.0 : (confirming ? 0.72 : 0.0))
                    .allowsHitTesting(false)
            }

            // 2. Electric blue-violet outer halo ring (fast orbit while connecting, graceful flow while connected)
            orbElectricHalo(busy: busy, connected: connected)
                .frame(width: 88, height: 88)
                .allowsHitTesting(false)

            // 3. Translucent glass & electric aurora core orb button
            Button(action: action) {
                ZStack {
                    if confirming && connected {
                        OrbCheckmarkShape()
                            .trim(from: 0, to: confirming ? 1 : 0)
                            .stroke(
                                ygTheme.buttonText,
                                style: StrokeStyle(lineWidth: 3.0, lineCap: .round, lineJoin: .round)
                            )
                            .frame(width: 28, height: 28)
                            .transition(reveal)
                    } else {
                        Image(systemName: symbol ?? "power")
                            .font(.system(size: busy ? 21 : 25, weight: .semibold))
                            .foregroundStyle(
                                connected
                                    ? ygTheme.buttonText
                                    : (busy ? ygTheme.accentInk : (hovering ? ygTheme.accentInk : Color.primary))
                            )
                            .id(symbol ?? "power")
                            .transition(reveal)
                    }
                }
                .frame(width: 76, height: 76)
                .contentShape(Circle())
                .animation(motion, value: symbol)
                .animation(motion, value: confirming)
            }
            .buttonStyle(
                AuroraOrbButtonStyle(
                    connected: connected,
                    busy: busy,
                    hovering: hovering,
                    theme: ygTheme
                )
            )
            .disabled(!state.canToggle)
            .onHover { hovering = $0 }
            .accessibilityLabel(Text(state.connectionActionTitle))
            .accessibilityValue(Text(state.publicStatus))
            .help(state.connectionActionTitle)
        }
        .frame(width: 92, height: 92)
        .onChange(of: connected) { isNowConnected in
            if isNowConnected && !reduceMotion {
                successGeneration += 1
                confirming = true
                burstPhase1 = false
                burstPhase2 = false
                withAnimation(.easeOut(duration: 0.72)) {
                    burstPhase1 = true
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.14) {
                    withAnimation(.easeOut(duration: 0.78)) {
                        burstPhase2 = true
                    }
                }
            } else {
                confirming = false
                burstPhase1 = false
                burstPhase2 = false
            }
        }
        .task(id: successGeneration) {
            guard confirming else { return }
            do {
                try await Task.sleep(for: .milliseconds(900))
                confirming = false
            } catch { }
        }
    }

    @ViewBuilder
    private func orbElectricHalo(busy: Bool, connected: Bool) -> some View {
        let active = busy || connected
        if active {
            if reduceMotion {
                Circle()
                    .strokeBorder(
                        AngularGradient(colors: ygTheme.electricHaloColors, center: .center),
                        lineWidth: 2.4
                    )
                    .opacity(busy ? 0.92 : 0.72)
            } else {
                TimelineView(.animation(
                    minimumInterval: busy ? 1.0 / 60.0 : 1.0 / 24.0,
                    paused: ygAnimationsPaused ?? (controlActiveState == .inactive)
                )) { tick in
                    let t = tick.date.timeIntervalSinceReferenceDate
                    let period: Double = busy ? 1.15 : 4.6
                    let spin = Angle.degrees((t / period).truncatingRemainder(dividingBy: 1.0) * 360.0)
                    let breathe = busy ? 0.95 : (0.64 + 0.22 * sin(t * 2.2))
                    let haloGradient = AngularGradient(colors: ygTheme.electricHaloColors, center: .center, angle: spin)

                    ZStack {
                        // Outer wide ambient electric bloom (layered translucent strokes, zero offscreen blur)
                        Circle()
                            .stroke(haloGradient, lineWidth: busy ? 10.0 : 7.8)
                            .padding(1.3)
                            .opacity(colorScheme == .dark ? breathe * 0.16 : breathe * 0.10)

                        // Mid soft electric halo
                        Circle()
                            .stroke(haloGradient, lineWidth: busy ? 5.8 : 4.5)
                            .padding(1.3)
                            .opacity(colorScheme == .dark ? breathe * 0.34 : breathe * 0.22)

                        // Primary continuous electric blue-violet ring
                        Circle()
                            .strokeBorder(haloGradient, lineWidth: busy ? 2.6 : 2.1)
                            .opacity(busy ? 0.98 : (colorScheme == .dark ? 0.88 : 0.76))

                        // Fast comet arc when handshaking/connecting
                        if busy {
                            Circle()
                                .trim(from: 0.0, to: 0.30)
                                .stroke(
                                    LinearGradient(
                                        colors: [.clear, YGThemeColor.auroraIce, .white],
                                        startPoint: .leading,
                                        endPoint: .trailing
                                    ),
                                    style: StrokeStyle(lineWidth: 2.8, lineCap: .round)
                                )
                                .rotationEffect(spin)
                                .padding(1.2)
                        }
                    }
                }
            }
        } else {
            // Subtle idle standby ring that wakes on hover
            Circle()
                .strokeBorder(
                    LinearGradient(
                        colors: [
                            YGThemeColor.auroraRoyal.opacity(hovering ? 0.68 : 0.28),
                            YGThemeColor.auroraIce.opacity(hovering ? 0.72 : 0.24),
                            YGThemeColor.auroraViolet.opacity(hovering ? 0.68 : 0.28)
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ),
                    lineWidth: hovering ? 2.0 : 1.5
                )
                .animation(YGMotion.hover(reduced: reduceMotion), value: hovering)
        }
    }
}

private struct OrbCheckmarkShape: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: rect.width * 0.20, y: rect.height * 0.52))
        path.addLine(to: CGPoint(x: rect.width * 0.42, y: rect.height * 0.73))
        path.addLine(to: CGPoint(x: rect.width * 0.80, y: rect.height * 0.28))
        return path
    }
}

private struct AuroraOrbButtonStyle: ButtonStyle {
    let connected: Bool
    let busy: Bool
    let hovering: Bool
    let theme: YGThemeColor

    @Environment(\.isEnabled) private var enabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        let pressed = enabled && configuration.isPressed
        let activeHover = enabled && hovering
        configuration.label
            .background(
                YGAuroraSurface(
                    shape: Circle(),
                    style: connected ? .accent : (busy ? .tinted : .elevated),
                    theme: theme,
                    hovering: activeHover,
                    pressed: pressed
                )
            )
            .scaleEffect(pressed && !reduceMotion ? 0.96 : 1)
            .opacity(enabled ? 1 : 0.65)
            .animation(pressed ? nil : YGMotion.pressRelease(reduced: reduceMotion), value: pressed)
            .animation(YGMotion.hover(reduced: reduceMotion), value: activeHover)
    }
}

/// 40pt round power control for the menu bar popover's first module. Click only; never bound to Return.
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
                    ConnectionOrbit(switching: state.switchingID != nil, reversing: symbol == "power", theme: ygTheme)
                        .padding(2.5)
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
        .buttonStyle(PowerStyle(connected: state.isConnected, busy: busy, hovering: hovering, theme: ygTheme))
        .disabled(!state.canToggle)
        .onHover { hovering = $0 }
        .accessibilityLabel(Text(state.connectionActionTitle))
        .accessibilityValue(Text(state.publicStatus))
        .help(state.connectionActionTitle)
    }
}

private struct PowerStyle: ButtonStyle {
    let connected: Bool
    let busy: Bool
    let hovering: Bool
    let theme: YGThemeColor

    @Environment(\.isEnabled) private var enabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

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
            .background(
                YGAuroraSurface(
                    shape: circle,
                    style: connected ? .accent : (busy ? .tinted : .elevated),
                    theme: theme,
                    hovering: highlighted,
                    pressed: pressed
                )
            )
            .overlay {
                YGElectricAuraBorder(
                    shape: circle,
                    active: busy || connected,
                    busy: busy,
                    connected: connected,
                    theme: theme,
                    lineWidth: 1.6
                )
                .padding(-2)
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
        let busy = symbol != nil
        let radius: CGFloat = compact ? 8 : 10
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
                    theme: ygTheme,
                    ink: markColor
                )
                .frame(width: compact ? 15 : 18, height: compact ? 15 : 18)

                Text(actionTitle)
                    .font(.yg(compact ? 12 : 12.5, weight: .semibold))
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
                busy: busy,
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
    let busy: Bool
    let connected: Bool
    let compact: Bool
    let hovering: Bool
    let radius: CGFloat
    let theme: YGThemeColor

    @Environment(\.isEnabled) private var enabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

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

        configuration.label
            .foregroundStyle(ink)
            .background {
                if destructiveHover {
                    shape
                        .fill(YGGlassTokens.cardSolidBackground)
                        .overlay(shape.fill(YGPalette.destructive.opacity(0.10)))
                        .overlay(shape.strokeBorder(YGPalette.destructive.opacity(0.42), lineWidth: 1.0))
                } else {
                    YGAuroraSurface(
                        shape: shape,
                        style: prominent ? .accent : (busy || connected ? .tinted : .elevated),
                        theme: theme,
                        hovering: highlighted,
                        pressed: pressed
                    )
                }
            }
            .overlay {
                if !destructiveHover {
                    YGElectricAuraBorder(
                        shape: shape,
                        active: busy || connected,
                        busy: busy,
                        connected: connected,
                        theme: theme,
                        lineWidth: 1.5
                    )
                }
            }
            .scaleEffect(pressed && !reduceMotion ? (compact ? 0.975 : 0.985) : 1)
            .opacity(enabled || !prominent ? 1 : 0.62)
            .animation(pressed ? nil : YGMotion.pressRelease(reduced: reduceMotion), value: visualState)
    }
}

private struct ConnectionMark: View {
    let connected: Bool
    let symbol: String?
    let switching: Bool
    let prominent: Bool
    let theme: YGThemeColor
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
                ConnectionOrbit(switching: switching, reversing: symbol == "power", theme: theme)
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
                try await Task.sleep(for: .milliseconds(750))
                confirming = false
            } catch { }
        }
        .accessibilityHidden(true)
    }
}

private struct ConnectionOrbit: View {
    let switching: Bool
    let reversing: Bool
    let theme: YGThemeColor
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.controlActiveState) private var controlActiveState
    @Environment(\.ygAnimationsPaused) private var ygAnimationsPaused

    var body: some View {
        Group {
            if reduceMotion {
                arcs
            } else {
                TimelineView(.animation(
                    minimumInterval: 1.0 / 60.0,
                    paused: ygAnimationsPaused ?? (controlActiveState == .inactive)
                )) { tick in
                    let turns = tick.date.timeIntervalSinceReferenceDate / 1.0
                    arcs.rotationEffect(.degrees(turns.truncatingRemainder(dividingBy: 1) * 360))
                }
            }
        }
        .scaleEffect(x: reversing ? -1 : 1, y: 1)
    }

    private var arcs: some View {
        let arc = Circle().trim(from: 0, to: switching ? 0.36 : 0.68)
            .stroke(
                AngularGradient(
                    colors: [.clear, theme.gradientStart, YGThemeColor.auroraIce, theme.gradientEnd],
                    center: .center,
                    startAngle: .degrees(0),
                    endAngle: .degrees(switching ? 130 : 245)
                ),
                style: StrokeStyle(lineWidth: 2.0, lineCap: .round)
            )
        return ZStack {
            arc
            if switching { arc.rotationEffect(.degrees(180)) }
        }
    }
}

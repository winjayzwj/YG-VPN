import SwiftUI

private struct YGAnimationsPausedKey: EnvironmentKey {
    static let defaultValue: Bool? = nil
}

extension EnvironmentValues {
    /// Explicit override for pausing aurora animations and timers (e.g., menu-bar `.nonactivatingPanel`
    /// tracks panel visibility instead of `controlActiveState`, which stays `.inactive` when the app is not active).
    var ygAnimationsPaused: Bool? {
        get { self[YGAnimationsPausedKey.self] }
        set { self[YGAnimationsPausedKey.self] = newValue }
    }
}

/// Animated electric blue-violet ring border for connecting, success burst, and live connected states.
struct YGElectricAuraBorder<S: InsettableShape>: View {
    let shape: S
    let active: Bool
    let busy: Bool
    let connected: Bool
    let theme: YGThemeColor
    var lineWidth: CGFloat = 1.6

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.controlActiveState) private var controlActiveState
    @Environment(\.ygAnimationsPaused) private var ygAnimationsPaused
    @State private var pulseActive = false
    @State private var pulseProgress: CGFloat = 0
    @State private var pulseTask: Task<Void, Never>?

    var body: some View {
        let animationsPaused = ygAnimationsPaused ?? (controlActiveState == .inactive)
        ZStack {
            if active {
                if reduceMotion {
                    staticElectricBorder
                } else {
                    TimelineView(.animation(
                        minimumInterval: busy ? 1.0 / 60.0 : 1.0 / 24.0,
                        paused: animationsPaused
                    )) { timeline in
                        let t = timeline.date.timeIntervalSinceReferenceDate
                        let period: Double = busy ? 1.35 : 5.2
                        let angle = Angle.degrees((t / period).truncatingRemainder(dividingBy: 1.0) * 360.0)
                        let breathe = busy ? 0.92 : (0.52 + 0.18 * sin(t * 2.1))
                        let auraGradient = AngularGradient(
                            colors: theme.electricHaloColors,
                            center: .center,
                            angle: angle
                        )

                        ZStack {
                            // Outer wide soft neon bloom (layered translucent strokes, zero offscreen blur)
                            shape
                                .stroke(auraGradient, lineWidth: lineWidth + (busy ? 5.4 : 3.6))
                                .opacity(colorScheme == .dark ? breathe * 0.16 : breathe * 0.10)

                            // Mid soft electric glow
                            shape
                                .stroke(auraGradient, lineWidth: lineWidth + (busy ? 2.6 : 1.7))
                                .opacity(colorScheme == .dark ? breathe * 0.34 : breathe * 0.21)

                            // Crisp core electric stroke
                            shape
                                .strokeBorder(
                                    auraGradient,
                                    lineWidth: busy ? lineWidth + 0.35 : lineWidth
                                )
                                .opacity(busy ? 0.96 : (colorScheme == .dark ? 0.72 : 0.56))
                        }
                    }
                }
            }

            // One-shot outward aurora shimmer when connection succeeds
            if pulseActive && !reduceMotion {
                let pulseGradient = LinearGradient(
                    colors: [YGThemeColor.auroraIce, YGThemeColor.auroraLavender, YGThemeColor.auroraViolet],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )
                let fade = Double(1.0 - pulseProgress)
                let scale = 1.0 + 0.04 * pulseProgress

                ZStack {
                    shape
                        .stroke(pulseGradient, lineWidth: 4.8)
                        .opacity(fade * 0.28)
                    shape
                        .strokeBorder(pulseGradient, lineWidth: 2.2)
                        .opacity(fade * 0.85)
                }
                .scaleEffect(scale)
            }
        }
        .onChange(of: connected) { isNowConnected in
            pulseTask?.cancel()
            pulseTask = nil
            guard isNowConnected, !reduceMotion else {
                pulseActive = false
                pulseProgress = 0
                return
            }
            pulseProgress = 0
            pulseActive = true
            pulseTask = Task { @MainActor in
                do {
                    try await Task.sleep(for: .milliseconds(16))
                } catch {
                    return
                }
                guard !Task.isCancelled else { return }
                withAnimation(.easeOut(duration: 0.72)) {
                    pulseProgress = 1
                }
                do {
                    try await Task.sleep(for: .milliseconds(760))
                } catch {
                    return
                }
                guard !Task.isCancelled else { return }
                pulseActive = false
                pulseProgress = 0
                pulseTask = nil
            }
        }
        .onDisappear {
            pulseTask?.cancel()
            pulseTask = nil
            pulseActive = false
            pulseProgress = 0
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }

    private var staticElectricBorder: some View {
        shape
            .strokeBorder(
                LinearGradient(
                    colors: [YGThemeColor.auroraRoyal, YGThemeColor.auroraIce, YGThemeColor.auroraViolet],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                ),
                lineWidth: lineWidth
            )
            .opacity(busy ? 0.9 : 0.65)
    }
}

/// Pure SwiftUI high-contrast mini spinner that never turns dark/invisible under custom dark window appearances.
struct YGAuroraMiniSpinner: View {
    var size: CGFloat = 13
    var lineWidth: CGFloat = 2.0

    @Environment(\.ygTheme) private var ygTheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.controlActiveState) private var controlActiveState
    @Environment(\.ygAnimationsPaused) private var ygAnimationsPaused

    var body: some View {
        let animationsPaused = ygAnimationsPaused ?? (controlActiveState == .inactive)
        if reduceMotion {
            arc
        } else {
            TimelineView(.animation(minimumInterval: 1.0 / 60.0, paused: animationsPaused)) { tick in
                let turns = tick.date.timeIntervalSinceReferenceDate / 0.85
                arc.rotationEffect(.degrees(turns.truncatingRemainder(dividingBy: 1.0) * 360.0))
            }
        }
    }

    private var arc: some View {
        Circle()
            .trim(from: 0.08, to: 0.78)
            .stroke(
                ygTheme.barGradient,
                style: StrokeStyle(lineWidth: lineWidth, lineCap: .round)
            )
            .frame(width: size, height: size)
    }
}

/// Spinning refresh symbol with 60 FPS cap and inactive-window pause guard.
struct YGRefreshSymbol: View {
    let spinning: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.controlActiveState) private var controlActiveState
    @Environment(\.ygAnimationsPaused) private var ygAnimationsPaused

    var body: some View {
        let animationsPaused = ygAnimationsPaused ?? (controlActiveState == .inactive)
        if spinning && !reduceMotion {
            TimelineView(.animation(minimumInterval: 1.0 / 60.0, paused: animationsPaused)) { tick in
                let turns = tick.date.timeIntervalSinceReferenceDate / 1.1
                Image(systemName: "arrow.triangle.2.circlepath")
                    .font(.system(size: 11, weight: .medium))
                    .rotationEffect(.degrees(turns.truncatingRemainder(dividingBy: 1) * 360))
            }
        } else {
            Image(systemName: "arrow.triangle.2.circlepath")
                .font(.system(size: 11, weight: .medium))
        }
    }
}

/// Animated electric blue-violet flowing data track between 本机 -> 节点 -> 出口.
struct YGFlowingRouteTrack: View {
    let isConnected: Bool
    let isBusy: Bool
    let phaseOffset: Double
    let theme: YGThemeColor

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.controlActiveState) private var controlActiveState
    @Environment(\.ygAnimationsPaused) private var ygAnimationsPaused

    var body: some View {
        let animationsPaused = ygAnimationsPaused ?? (controlActiveState == .inactive)
        if isConnected || isBusy {
            if reduceMotion {
                staticAuroraLine
            } else {
                TimelineView(.animation(
                    minimumInterval: isBusy ? 1.0 / 60.0 : 1.0 / 30.0,
                    paused: animationsPaused
                )) { tick in
                    let t = tick.date.timeIntervalSinceReferenceDate
                    Canvas { context, size in
                        let w = size.width
                        let midY = size.height * 0.5
                        guard w > 16 else { return }

                        let startPt = CGPoint(x: 6, y: midY)
                        let endPt = CGPoint(x: w - 6, y: midY)
                        var basePath = Path()
                        basePath.move(to: startPt)
                        basePath.addLine(to: endPt)

                        let railColors: [Color] = [
                            theme.gradientStart.opacity(0.35),
                            YGThemeColor.auroraIce.opacity(0.75),
                            YGThemeColor.auroraLavender.opacity(0.75),
                            theme.gradientEnd.opacity(0.45)
                        ]

                        // 1. Soft neon underglow when connected (layered wide translucent strokes, zero offscreen blur)
                        if isConnected {
                            let dark = colorScheme == .dark
                            let outerGlowColors: [Color] = [
                                theme.gradientStart.opacity(dark ? 0.12 : 0.08),
                                YGThemeColor.auroraIce.opacity(dark ? 0.20 : 0.14),
                                YGThemeColor.auroraLavender.opacity(dark ? 0.20 : 0.14),
                                theme.gradientEnd.opacity(dark ? 0.14 : 0.09)
                            ]
                            let innerGlowColors: [Color] = [
                                theme.gradientStart.opacity(dark ? 0.22 : 0.16),
                                YGThemeColor.auroraIce.opacity(dark ? 0.36 : 0.26),
                                YGThemeColor.auroraLavender.opacity(dark ? 0.36 : 0.26),
                                theme.gradientEnd.opacity(dark ? 0.26 : 0.18)
                            ]
                            context.stroke(
                                basePath,
                                with: .linearGradient(
                                    Gradient(colors: outerGlowColors),
                                    startPoint: startPt,
                                    endPoint: endPt
                                ),
                                style: StrokeStyle(lineWidth: 8.5, lineCap: .round)
                            )
                            context.stroke(
                                basePath,
                                with: .linearGradient(
                                    Gradient(colors: innerGlowColors),
                                    startPoint: startPt,
                                    endPoint: endPt
                                ),
                                style: StrokeStyle(lineWidth: 5.0, lineCap: .round)
                            )
                        }

                        // 2. Crisp core track
                        context.stroke(
                            basePath,
                            with: .linearGradient(
                                Gradient(colors: railColors),
                                startPoint: startPt,
                                endPoint: endPt
                            ),
                            style: StrokeStyle(lineWidth: isConnected ? 2.0 : 1.6, lineCap: .round)
                        )

                        // 3. Flowing electric comet beams & micro data particles from left -> right
                        let speed: Double = isBusy ? 0.95 : 0.62
                        let beamCount = isConnected ? 2 : 1
                        let inset: CGFloat = 14
                        let span = max(8, w - inset * 2)

                        for i in 0..<beamCount {
                            let progress = (t * speed + phaseOffset + Double(i) * (1.0 / Double(beamCount)))
                                .truncatingRemainder(dividingBy: 1.0)
                            let edgeAlpha = min(1.0, min(progress / 0.12, (1.0 - progress) / 0.12))
                            guard edgeAlpha > 0.02 else { continue }

                            let headX = inset + CGFloat(progress) * span
                            let tailLen = min(span * (isBusy ? 0.32 : 0.26), 66)
                            let tailX = max(inset, headX - tailLen)

                            if headX > tailX + 2 {
                                var comet = Path()
                                let cometStart = CGPoint(x: tailX, y: midY)
                                let cometEnd = CGPoint(x: headX, y: midY)
                                comet.move(to: cometStart)
                                comet.addLine(to: cometEnd)

                                let dark = colorScheme == .dark
                                let cometGradient: Gradient = dark
                                    ? Gradient(stops: [
                                        .init(color: theme.gradientStart.opacity(0.0), location: 0.0),
                                        .init(color: YGThemeColor.auroraIce.opacity(0.76 * edgeAlpha), location: 0.55),
                                        .init(color: YGThemeColor.auroraLavender.opacity(0.95 * edgeAlpha), location: 0.85),
                                        .init(color: Color.white.opacity(0.98 * edgeAlpha), location: 1.0),
                                    ])
                                    : Gradient(stops: [
                                        .init(color: theme.gradientStart.opacity(0.0), location: 0.0),
                                        .init(color: theme.gradientStart.opacity(0.72 * edgeAlpha), location: 0.45),
                                        .init(color: YGThemeColor.auroraPeriwinkle.opacity(0.92 * edgeAlpha), location: 0.78),
                                        .init(color: theme.gradientEnd.opacity(0.98 * edgeAlpha), location: 1.0),
                                    ])

                                // Glowing aura around comet (layered wide translucent strokes, zero offscreen blur)
                                let cometOuterGradient = Gradient(stops: [
                                    .init(color: theme.gradientStart.opacity(0.0), location: 0.0),
                                    .init(color: YGThemeColor.auroraIce.opacity((dark ? 0.18 : 0.12) * edgeAlpha), location: 0.50),
                                    .init(color: YGThemeColor.auroraLavender.opacity((dark ? 0.24 : 0.16) * edgeAlpha), location: 0.85),
                                    .init(color: (dark ? Color.white : theme.gradientEnd).opacity((dark ? 0.26 : 0.18) * edgeAlpha), location: 1.0),
                                ])
                                let cometMidGradient = Gradient(stops: [
                                    .init(color: theme.gradientStart.opacity(0.0), location: 0.0),
                                    .init(color: YGThemeColor.auroraIce.opacity((dark ? 0.34 : 0.24) * edgeAlpha), location: 0.55),
                                    .init(color: YGThemeColor.auroraLavender.opacity((dark ? 0.44 : 0.32) * edgeAlpha), location: 0.85),
                                    .init(color: (dark ? Color.white : theme.gradientEnd).opacity((dark ? 0.48 : 0.36) * edgeAlpha), location: 1.0),
                                ])
                                context.stroke(
                                    comet,
                                    with: .linearGradient(
                                        cometOuterGradient,
                                        startPoint: cometStart,
                                        endPoint: cometEnd
                                    ),
                                    style: StrokeStyle(lineWidth: dark ? 8.0 : 6.8, lineCap: .round)
                                )
                                context.stroke(
                                    comet,
                                    with: .linearGradient(
                                        cometMidGradient,
                                        startPoint: cometStart,
                                        endPoint: cometEnd
                                    ),
                                    style: StrokeStyle(lineWidth: dark ? 4.8 : 4.2, lineCap: .round)
                                )

                                // Razor bright beam core
                                context.stroke(
                                    comet,
                                    with: .linearGradient(
                                        cometGradient,
                                        startPoint: cometStart,
                                        endPoint: cometEnd
                                    ),
                                    style: StrokeStyle(lineWidth: 2.4, lineCap: .round)
                                )

                                // Bright spark head dot
                                let dotRect = CGRect(x: headX - 2.3, y: midY - 2.3, width: 4.6, height: 4.6)
                                context.fill(
                                    Path(ellipseIn: dotRect),
                                    with: .color((dark ? Color.white : YGThemeColor.auroraViolet).opacity(edgeAlpha))
                                )
                            }
                        }

                        // 4. Breathing terminal anchor nodes
                        let pulse = 0.72 + 0.28 * sin(t * 3.0 + phaseOffset * 6.0)
                        for anchorX in [CGFloat(10), w - 10] {
                            let haloRect = CGRect(x: anchorX - 4.8, y: midY - 4.8, width: 9.6, height: 9.6)
                            context.fill(
                                Path(ellipseIn: haloRect),
                                with: .color(YGThemeColor.auroraIce.opacity(0.28 * pulse))
                            )
                            let coreRect = CGRect(x: anchorX - 2.6, y: midY - 2.6, width: 5.2, height: 5.2)
                            context.fill(
                                Path(ellipseIn: coreRect),
                                with: .color(anchorX < w * 0.5 ? theme.gradientStart : theme.gradientEnd)
                            )
                        }
                    }
                }
            }
        } else {
            // Calm dashed standby line when disconnected
            Canvas { context, size in
                let midY = size.height * 0.5
                var line = Path()
                line.move(to: CGPoint(x: 6, y: midY))
                line.addLine(to: CGPoint(x: max(6, size.width - 6), y: midY))
                context.stroke(
                    line,
                    with: .color(YGGlassTokens.hairline),
                    style: StrokeStyle(lineWidth: 1.5, lineCap: .round, dash: [4, 4])
                )
            }
        }
    }

    private var staticAuroraLine: some View {
        ZStack {
            Capsule()
                .fill(theme.barGradient)
                .frame(height: 2)
                .padding(.horizontal, 6)
            HStack {
                Circle().fill(theme.gradientStart).frame(width: 5.5, height: 5.5)
                Spacer()
                Circle().fill(theme.gradientEnd).frame(width: 5.5, height: 5.5)
            }
            .padding(.horizontal, 10)
        }
    }
}

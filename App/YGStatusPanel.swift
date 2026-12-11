import AppKit
import SwiftUI

private struct MenuContentSize: PreferenceKey {
    static let defaultValue = CGSize.zero
    static func reduce(value: inout CGSize, nextValue: () -> CGSize) { value = nextValue() }
}

@MainActor
private final class YGStatusPanelVisibility: ObservableObject {
    @Published var isVisible = false
}

private struct YGStatusPanelRoot<Content: View>: View {
    @ObservedObject var visibility: YGStatusPanelVisibility
    let content: Content

    var body: some View {
        content
            .environment(\.ygAnimationsPaused, !visibility.isVisible)
    }
}

/// A menu-bar panel with a clear window between the independently frosted groups.
@MainActor
final class YGStatusPanel: NSPanel {
    private var fittedSize = NSSize(width: 226, height: 240)
    private let visibilityState = YGStatusPanelVisibility()
    /// Called with true after the panel is shown and false after it is dismissed.
    var onVisibilityChange: ((Bool) -> Void)?
    private weak var anchor: NSStatusBarButton?
    private var globalMouse: Any?
    private var localMouse: Any?
    private var anchorMoved: NSObjectProtocol?

    init() {
        super.init(contentRect: .zero, styleMask: [.borderless, .nonactivatingPanel],
                   backing: .buffered, defer: false)
        title = "意构加速"
        isOpaque = false
        backgroundColor = .clear
        hasShadow = true
        isReleasedWhenClosed = false
        hidesOnDeactivate = false
        isMovable = false
        level = .popUpMenu
        collectionBehavior = [.transient, .moveToActiveSpace, .fullScreenAuxiliary]
        animationBehavior = .utilityWindow
        YGThemeStore.applyAppearance(YGThemeStore.currentAppearance, to: self)
    }

    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
    override func cancelOperation(_ sender: Any?) { dismiss() }
    override func orderOut(_ sender: Any?) {
        super.orderOut(sender)
        if visibilityState.isVisible {
            visibilityState.isVisible = false
        }
    }

    func install<Content: View>(_ content: Content) {
        let view = YGStatusPanelRoot(visibility: visibilityState, content: content)
            .fixedSize()
            .background(GeometryReader { p in Color.clear.preference(key: MenuContentSize.self, value: p.size) })
            .onPreferenceChange(MenuContentSize.self) { [weak self] size in
                guard let self, size.width > 0, size.height > 0 else { return }
                let fitted = NSSize(width: ceil(size.width), height: ceil(size.height))
                guard fitted != self.fittedSize else { return }
                self.fittedSize = fitted
                if self.isVisible { self.positionAtAnchor() }
            }
        let host = NSHostingController(rootView: view.fontDesign(.rounded))
        host.sizingOptions = [.preferredContentSize]
        contentViewController = host
        let ideal = host.sizeThatFits(in: NSSize(width: 226, height: 1600))
        if ideal.width > 0 && ideal.height > 0 { fittedSize = ideal }
    }

    func present(from button: NSStatusBarButton) {
        anchor = button
        YGThemeStore.applyAppearance(YGThemeStore.currentAppearance, to: self)
        positionAtAnchor()
        animationBehavior = NSWorkspace.shared.accessibilityDisplayShouldReduceMotion ? .none : .utilityWindow
        visibilityState.isVisible = true
        makeKeyAndOrderFront(nil)
        defer { onVisibilityChange?(true) }
        guard localMouse == nil else { return }
        if let bar = button.window {
            anchorMoved = NotificationCenter.default.addObserver(forName: NSWindow.didMoveNotification, object: bar, queue: .main) { [weak self] _ in
                Task { @MainActor in self?.positionAtAnchor() }
            }
        }
        let events: NSEvent.EventTypeMask = [.leftMouseDown, .rightMouseDown, .otherMouseDown]
        localMouse = NSEvent.addLocalMonitorForEvents(matching: events) { [weak self] event in
            guard let self else { return event }
            if event.window !== self && event.window !== self.anchor?.window &&
                (event.window?.level.rawValue ?? 0) < NSWindow.Level.popUpMenu.rawValue {
                self.dismiss()
            }
            return event
        }
        globalMouse = NSEvent.addGlobalMonitorForEvents(matching: events) { [weak self] _ in
            self?.dismiss()
        }
    }

    private func positionAtAnchor() {
        guard let button = anchor, let bar = button.window, let screen = bar.screen ?? NSScreen.main else { return }
        let rect = bar.convertToScreen(button.convert(button.bounds, to: nil))
        let bounds = screen.visibleFrame.insetBy(dx: 3, dy: 3)
        let width = min(ceil(fittedSize.width), bounds.width)
        let height = min(ceil(fittedSize.height), bounds.height)
        // A newly inserted status item can briefly report a frame at the origin.
        let hasMenuFrame = rect.maxY >= screen.visibleFrame.maxY - 2 && rect.intersects(screen.frame)
        let x = min(max(hasMenuFrame ? rect.midX - width / 2 : bounds.maxX - width, bounds.minX), bounds.maxX - width)
        let y = min(max((hasMenuFrame ? rect.minY : bounds.maxY) - height - 3, bounds.minY), bounds.maxY - height)
        setFrame(NSRect(x: round(x), y: round(y), width: width, height: height), display: true)
    }

    func dismiss() {
        orderOut(nil)
        if let monitor = localMouse { NSEvent.removeMonitor(monitor); localMouse = nil }
        if let monitor = globalMouse { NSEvent.removeMonitor(monitor); globalMouse = nil }
        if let observer = anchorMoved { NotificationCenter.default.removeObserver(observer); anchorMoved = nil }
        anchor = nil
        onVisibilityChange?(false)
    }
}

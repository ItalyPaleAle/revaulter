import SwiftUI
#if os(iOS)
import UIKit
#else
import AppKit
#endif

extension View {
    /// Calls onActivity for every touch, click, or key press in the window, for the idle lock
    func trackingUserActivity(_ onActivity: @escaping @MainActor () -> Void) -> some View {
        background(ActivityTracker(onActivity: onActivity).frame(width: 0, height: 0))
    }
}

#if os(iOS)
private struct ActivityTracker: UIViewRepresentable {
    let onActivity: @MainActor () -> Void

    func makeUIView(context: Context) -> TrackerView {
        TrackerView(onActivity: onActivity)
    }

    func updateUIView(_ view: TrackerView, context: Context) {}

    /// Adds a recognizer to the window that sees every touch but never interferes with it
    final class TrackerView: UIView {
        private let recognizer: TouchObserver

        init(onActivity: @escaping @MainActor () -> Void) {
            recognizer = TouchObserver(onActivity: onActivity)
            super.init(frame: .zero)
            isUserInteractionEnabled = false
        }

        required init?(coder: NSCoder) {
            nil
        }

        override func didMoveToWindow() {
            super.didMoveToWindow()
            recognizer.view?.removeGestureRecognizer(recognizer)
            window?.addGestureRecognizer(recognizer)
        }
    }

    final class TouchObserver: UIGestureRecognizer, UIGestureRecognizerDelegate {
        private let onActivity: @MainActor () -> Void

        init(onActivity: @escaping @MainActor () -> Void) {
            self.onActivity = onActivity
            super.init(target: nil, action: nil)
            cancelsTouchesInView = false
            delaysTouchesBegan = false
            delaysTouchesEnded = false
            delegate = self
        }

        override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
            onActivity()
            state = .failed
        }

        override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent) {
            onActivity()
            state = .failed
        }

        func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer, shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer) -> Bool {
            true
        }
    }
}
#else
private struct ActivityTracker: NSViewRepresentable {
    let onActivity: @MainActor () -> Void

    func makeNSView(context: Context) -> TrackerView {
        TrackerView(onActivity: onActivity)
    }

    func updateNSView(_ view: TrackerView, context: Context) {}

    final class TrackerView: NSView {
        private let onActivity: @MainActor () -> Void
        private var monitor: Any?

        init(onActivity: @escaping @MainActor () -> Void) {
            self.onActivity = onActivity
            super.init(frame: .zero)
        }

        required init?(coder: NSCoder) {
            nil
        }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let monitor {
                NSEvent.removeMonitor(monitor)
                self.monitor = nil
            }
            guard window != nil else {
                return
            }
            let onActivity = self.onActivity
            monitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel, .mouseMoved]) { event in
                MainActor.assumeIsolated {
                    onActivity()
                }
                return event
            }
        }
    }
}
#endif

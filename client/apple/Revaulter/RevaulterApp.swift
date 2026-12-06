import RevaulterKit
import SwiftUI

@main
struct RevaulterApp: App {
    @State private var model = Self.makeModel()

    var body: some Scene {
        #if os(macOS)
        Window("Revaulter", id: "main") {
            RootView()
                .environment(model)
        }
        .handlesExternalEvents(matching: ["*"])
        #else
        WindowGroup {
            RootView()
                .environment(model)
                .handlesExternalEvents(preferring: ["*"], allowing: ["*"])
        }
        .handlesExternalEvents(matching: ["*"])
        #endif
    }

    private static func makeModel() -> AppModel {
        #if DEBUG && targetEnvironment(simulator)
        // The iOS Simulator has no Secure Enclave, so DEBUG builds use software keys there
        // Release builds always use the Secure Enclave, and pairing fails where it's missing
        return AppModel.live(keyStorage: .simulatorSoftwareKeys)
        #else
        return AppModel.live(keyStorage: .secureEnclave)
        #endif
    }
}

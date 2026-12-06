import Foundation
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif
#if canImport(AppKit)
import AppKit
import SystemConfiguration
#endif

/// Small platform differences between iOS and macOS
enum Platform {
    /// A default name for this device's credential, which the user can change while pairing
    @MainActor
    static var defaultDeviceName: String {
        #if os(macOS)
        let name = (SCDynamicStoreCopyComputerName(nil, nil) as String?)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return name.isEmpty ? "Mac" : name
        #else
        let model = UIDevice.current.model
        let name = UIDevice.current.name
        // Without the user-assigned device name entitlement, the name is just the model
        return name.isEmpty ? model : name
        #endif
    }

    static var isMac: Bool {
        #if os(macOS)
        true
        #else
        false
        #endif
    }

    @MainActor
    static func copy(_ text: String) {
        #if os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #else
        UIPasteboard.general.string = text
        #endif
    }

    @MainActor
    static func pastedString() -> String? {
        #if os(macOS)
        NSPasteboard.general.string(forType: .string)
        #else
        UIPasteboard.general.string
        #endif
    }
}

extension View {
    /// Inline navigation titles on iPhone and iPad, a no-op on the Mac
    func inlineNavigationTitle() -> some View {
        #if os(iOS)
        navigationBarTitleDisplayMode(.inline)
        #else
        self
        #endif
    }

    /// Disables autocapitalization and autocorrection for codes, URLs, and IDs
    func plainTextEntry() -> some View {
        #if os(iOS)
        textInputAutocapitalization(.never).autocorrectionDisabled()
        #else
        autocorrectionDisabled()
        #endif
    }
}

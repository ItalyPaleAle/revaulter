import CoreImage
import CoreImage.CIFilterBuiltins
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif
#if canImport(AppKit)
import AppKit
#endif

extension Color {
    // Small text on grouped surfaces needs a deeper red in light mode
    static let criticalText = Color(light: 0xB91C1C, dark: 0xFF8178)
    static let emerald = Color(light: 0x047857, dark: 0x34D399)

    /// A color with separate light and dark variants, given as 0xRRGGBB
    init(light: UInt32, dark: UInt32) {
        #if os(macOS)
        self.init(nsColor: NSColor(name: nil) { appearance in
            let isDark = appearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua
            return NSColor(rgb: isDark ? dark : light)
        })
        #else
        self.init(uiColor: UIColor { traits in
            UIColor(rgb: traits.userInterfaceStyle == .dark ? dark : light)
        })
        #endif
    }
}

#if os(macOS)
private extension NSColor {
    convenience init(rgb: UInt32) {
        self.init(srgbRed: CGFloat((rgb >> 16) & 0xFF) / 255, green: CGFloat((rgb >> 8) & 0xFF) / 255, blue: CGFloat(rgb & 0xFF) / 255, alpha: 1)
    }
}
#else
private extension UIColor {
    convenience init(rgb: UInt32) {
        self.init(red: CGFloat((rgb >> 16) & 0xFF) / 255, green: CGFloat((rgb >> 8) & 0xFF) / 255, blue: CGFloat(rgb & 0xFF) / 255, alpha: 1)
    }
}
#endif

/// The ring and chevrons from Revaulter's 64-point icon
struct RevaulterMark: View {
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 14)
                .fill(.primary)
                .frame(width: 60, height: 60)
            Circle()
                .stroke(lineWidth: 2.5)
                .frame(width: 36, height: 36)
                .foregroundStyle(.background)
            ForEach([CGFloat(24), CGFloat(32)], id: \.self) { x in
                Path { path in
                    path.move(to: CGPoint(x: x, y: 24))
                    path.addLine(to: CGPoint(x: x + 8, y: 32))
                    path.addLine(to: CGPoint(x: x, y: 40))
                }
                .stroke(.background, style: StrokeStyle(lineWidth: 3.5, lineCap: .round, lineJoin: .round))
                .opacity(x == 24 ? 1 : 0.5)
            }
        }
        .frame(width: 64, height: 64)
        .accessibilityHidden(true)
    }
}

/// Let the system size and highlight buttons, with Revaulter's monochrome fill for primary actions
extension View {
    func primaryActionStyle() -> some View {
        #if os(iOS)
        buttonStyle(.borderedProminent)
            .tint(Color(uiColor: .label))
            .foregroundStyle(Color(uiColor: .systemBackground))
            .controlSize(.large)
        #else
        buttonStyle(.borderedProminent)
        #endif
    }
}

/// Move trailing metadata below its label instead of squeezing either column
struct AdaptiveRow<Leading: View, Trailing: View>: View {
    let leading: Leading
    let trailing: Trailing

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(alignment: .firstTextBaseline, spacing: 0) {
                leading
                Spacer(minLength: 8)
                trailing
            }
            VStack(alignment: .leading, spacing: 3) {
                leading
                trailing
            }
        }
    }
}

/// Keep actions side by side only when all their labels fit at the current text size
struct AdaptiveActions<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: 8) { content }
            VStack(spacing: 8) { content }
        }
        #if os(iOS)
        .controlSize(.large)
        #endif
    }
}

/// Both sides of pairing show the same two groups, even on a narrow screen
struct PairingCodeText: View {
    let code: String
    @ScaledMetric(relativeTo: .largeTitle) private var size: CGFloat = 44

    var body: some View {
        Text(code)
            .font(.system(size: size, weight: .semibold, design: .monospaced))
            .tracking(3)
            .lineLimit(1)
            .minimumScaleFactor(0.3)
            .textSelection(.enabled)
            .accessibilityLabel(Text("Pairing code"))
            .accessibilityValue(Text(code).speechSpellsOutCharacters())
    }
}

/// The web app's colors and icons for each operation
struct OperationStyle {
    let label: String
    let systemImage: String
    let color: Color

    init(_ operation: String) {
        switch operation {
        case "encrypt":
            label = String(localized: "Encrypt")
            systemImage = "lock.fill"
            // Tailwind sky-700 and sky-400
            color = Color(light: 0x0369A1, dark: 0x38BDF8)
        case "decrypt":
            label = String(localized: "Decrypt")
            systemImage = "lock.open.fill"
            // Tailwind emerald-700 and emerald-400
            color = .emerald
        case "sign":
            label = String(localized: "Sign")
            systemImage = "signature"
            // Tailwind amber-700 and amber-400
            color = Color(light: 0xB45309, dark: 0xFBBF24)
        default:
            label = operation.capitalized
            systemImage = "questionmark"
            color = .secondary
        }
    }
}

/// A rounded square with the operation's icon
struct OperationBadge: View {
    let operation: String
    var size: CGFloat = 36

    var body: some View {
        let style = OperationStyle(operation)
        Image(systemName: style.systemImage)
            .font(.system(size: size * 0.45, weight: .semibold))
            .foregroundStyle(style.color)
            .frame(width: size, height: size)
            .background(style.color.opacity(0.14), in: RoundedRectangle(cornerRadius: size * 0.28, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// A circle with the account's initial
struct AccountAvatar: View {
    let title: String
    var size: CGFloat = 32

    var body: some View {
        Text(String(title.first.map { String($0) } ?? "?").uppercased())
            .font(.system(size: size * 0.45, weight: .semibold, design: .rounded))
            .foregroundStyle(Color.accentColor)
            .frame(width: size, height: size)
            .background(Color.accentColor.opacity(0.1), in: Circle())
            .accessibilityHidden(true)
    }
}

/// An anchor fingerprint in the CLI's groups of four, which can be selected and compared
struct FingerprintText: View {
    let fingerprint: String

    var body: some View {
        Text(fingerprint.isEmpty ? String(localized: "Unknown") : fingerprint)
            .font(.system(.callout, design: .monospaced))
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityLabel(Text("Anchor fingerprint \(fingerprint)"))
    }
}

/// A short error message
struct ErrorMessage: View {
    let error: RevaulterError

    var body: some View {
        Label {
            Text(error.message)
                .fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: "exclamationmark.triangle.fill")
        }
        .font(.callout)
        .foregroundStyle(Color.criticalText)
    }
}

/// The web app's warning for a wrapper that missed a password change
struct StaleWrapperBanner: View {
    var body: some View {
        Label {
            VStack(alignment: .leading, spacing: 4) {
                Text("This device uses an old password")
                    .font(.subheadline.weight(.semibold))
                Text("The password was changed on another device after this one was paired, so this device still unlocks with the password it had before. Set the password again in Settings to update it.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } icon: {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
}

/// Shown in DEBUG simulator builds, whose keys aren't in a Secure Enclave
struct SoftwareKeysNotice: View {
    var body: some View {
        Label("Development build: device keys are software keys, not Secure Enclave keys", systemImage: "hammer.fill")
            .font(.caption)
            .foregroundStyle(.orange)
    }
}

/// A QR code for a string
struct QRCodeImage: View {
    private static let ciContext = CIContext()

    let text: String
    @State private var cachedText = ""
    @State private var cachedImage: CGImage?

    var body: some View {
        let image = cachedText == text ? cachedImage : Self.render(text)
        Group {
            if let image {
                Image(decorative: image, scale: 1)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .accessibilityLabel(Text("Pairing QR code"))
            } else {
                Image(systemName: "qrcode")
                    .resizable()
                    .scaledToFit()
                    .foregroundStyle(.secondary)
            }
        }
        .onChange(of: text, initial: true) { _, newValue in
            cachedText = newValue
            cachedImage = Self.render(newValue)
        }
    }

    static func render(_ text: String) -> CGImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else {
            return nil
        }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        return ciContext.createCGImage(scaled, from: scaled.extent)
    }
}

/// A copy button that briefly confirms
struct CopyButton: View {
    let title: LocalizedStringKey
    let value: String
    @State private var copied = false

    var body: some View {
        Button {
            Platform.copy(value)
            copied = true
            Task {
                try? await Task.sleep(for: .seconds(1.5))
                copied = false
            }
        } label: {
            Label(copied ? LocalizedStringKey("Copied") : title, systemImage: copied ? "checkmark" : "doc.on.doc")
        }
    }
}

/// Covers the window while the app is in the background, so the app switcher doesn't show requests
struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Rectangle().fill(.background)
            RevaulterMark()
        }
        .ignoresSafeArea()
    }
}

extension Date {
    /// "in 4 min" or "3 min ago", relative to now
    func relative(to now: Date) -> String {
        let formatter = RelativeDateTimeFormatter()
        formatter.unitsStyle = .short
        return formatter.localizedString(for: self, relativeTo: now)
    }
}

/// Shortens IDs like the mockups do, as "kX3v…9QeA"
func shortID(_ id: String) -> String {
    guard id.count > 10 else {
        return id
    }
    return String(id.prefix(4)) + "…" + String(id.suffix(4))
}

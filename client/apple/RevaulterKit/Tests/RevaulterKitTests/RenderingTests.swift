#if os(macOS)
import AppKit
#endif
import Foundation
import Revaulter
import SwiftUI
import Testing
@testable import RevaulterKit

@Suite("Compact layouts")
@MainActor
struct CompactLayoutTests {
    @Test func longKeyUsesAnotherLine() throws {
        let summary = RequestSummary(state: "s1", status: "pending", operation: "sign", userId: "user-1", keyLabel: "production-release-signing-key", algorithm: "ES256", date: 0, expiry: 600)
        let heading = RequestHeading(summary: summary)
        let compact = try render(heading, width: 220)
        let wide = try render(heading, width: 700)
        #expect(compact.width <= 220)
        #expect(compact.height > wide.height)
    }

    @Test func buttonsStackWhenSpaceIsTight() throws {
        let actions = AdaptiveActions {
            Text("Decline all").frame(minWidth: 120, maxWidth: .infinity, minHeight: 44)
            Text("Approve all").frame(minWidth: 120, maxWidth: .infinity, minHeight: 44)
        }
        let compact = try render(actions, width: 220)
        let wide = try render(actions, width: 420)
        #expect(compact.width <= 220)
        #expect(compact.height >= 88)
        #expect(compact.height > wide.height)
    }

    private func render(_ view: some View, width: CGFloat) throws -> CGImage {
        let renderer = ImageRenderer(content: view)
        renderer.scale = 1
        renderer.proposedSize = ProposedViewSize(width: width, height: nil)
        return try #require(renderer.cgImage)
    }
}

#if os(macOS)
/// Renders the main screens offscreen, which catches layout crashes
/// Set REVAULTER_SNAPSHOT_DIR to also save them as PNG files for review
@Suite("Rendering")
@MainActor
struct RenderingTests {
    let items = InMemoryItemStore()
    let services: AppServices
    let model: AppModel

    init() throws {
        services = try AppServices(keyStorage: .simulatorSoftwareKeys, itemStore: items)
        model = AppModel(services: services, settings: AppSettings(defaults: UserDefaults(suiteName: "revaulter.tests.\(UUID())")!))
    }

    /// Stores a paired account without a server, as pairing leaves it
    private func pairedAccount() throws -> AccountModel {
        let handles = try SoftwareKeyFactory().createKeys()
        let state = #"{"credentialId":"c1","keyHandles":"\#(handles.base64EncodedString())","deviceName":"MacBook Pro","displayName":"Alex","passwordRequired":true}"#
        let key = AccountKey(server: "https://vault.example.com", userID: "user-1")
        try items.set(Data(state.utf8), service: KeychainAccountStore.service, account: key.storageName)
        try items.set(Data(String(repeating: "7f", count: 32).utf8), service: KeychainPinStore.service, account: key.storageName)
        model.loadAccounts()
        return try #require(model.accounts.first)
    }

    @Test func lockScreen() throws {
        let account = try pairedAccount()
        #expect(account.title == "Alex")
        #expect(account.passwordRequirement == .required)
        try render(LockView(account: account), name: "lock")
    }

    @Test func joinSteps() throws {
        let join = JoinModel(services: services) { _ in }
        try render(NavigationStack { JoinFlowView(join: join) }, name: "join-enter")

        let details = PairingDetails(payload: "", server: "https://vault.example.com", userID: "user-1", anchorFingerprint: Fingerprint.format(String(repeating: "7f3a91c2", count: 8)), alreadyPaired: false)
        try render(NavigationStack { JoinFlowView(join: join) }.onAppear { join.preview(.review(details)) }, name: "join-review")
        try render(NavigationStack { JoinFlowView(join: join) }.onAppear { join.preview(.checkCode(details, code: "482 913")) }, name: "join-code")
    }

    @Test func requestCards() throws {
        let account = try pairedAccount()
        let now = Date()
        let requests = try [
            ListedRequest(summary: RequestSummary(state: "s1", status: "pending", operation: "sign", userId: "user-1", keyLabel: "release-signing", algorithm: "ES256", requestor: "203.0.113.7", date: Int64(now.timeIntervalSince1970) - 180, expiry: Int64(now.timeIntervalSince1970) + 60, note: "v2.9.0 release")),
            ListedRequest(summary: RequestSummary(state: "s2", status: "pending", operation: "decrypt", userId: "user-1", keyLabel: "restic-backups", algorithm: "aes-256-gcm", requestor: "10.0.4.12", date: Int64(now.timeIntervalSince1970) - 60, expiry: Int64(now.timeIntervalSince1970) + 240, note: "nightly backup")),
            ListedRequest(summary: RequestSummary(state: "s3", status: "pending", operation: "encrypt", userId: "user-1", keyLabel: "luks-nas01", algorithm: "aes-256-gcm", requestor: "10.0.4.30", date: Int64(now.timeIntervalSince1970) - 360, expiry: Int64(now.timeIntervalSince1970) + 540, note: "rotate keyfile")),
        ]
        let cards = VStack(spacing: 12) {
            ForEach(requests) { request in
                RequestCard(account: account, request: request, now: now) {}
            }
        }
        .padding()
        try render(cards, name: "requests")
        let request = try #require(requests.first)
        try render(ApprovalSheet(account: account, request: request), name: "approval")

        var summary = request.summary
        summary.keyLabel = "production-release-signing-key"
        let longRequest = try ListedRequest(summary: summary)
        let card = RequestCard(account: account, request: longRequest, now: now) {}
            .padding()
        try render(card, name: "request-compact", size: CGSize(width: 320, height: 560))
    }

    @Test func accountSwitcherAndPairing() throws {
        _ = try pairedAccount()
        try render(AccountSwitcherView(), name: "switcher")
    }

    private func render<V: View>(_ view: V, name: String, size: CGSize = CGSize(width: 420, height: 820)) throws {
        for scheme in [ColorScheme.light, .dark] {
            let host = NSHostingView(rootView: view.environment(model).environment(\.colorScheme, scheme).frame(width: size.width, height: size.height))
            host.frame = CGRect(origin: .zero, size: size)
            let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
            window.appearance = NSAppearance(named: scheme == .dark ? .darkAqua : .aqua)
            window.contentView = host
            host.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date().addingTimeInterval(0.4))

            let rep = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
            host.cacheDisplay(in: host.bounds, to: rep)
            #expect(rep.pixelsWide > 0)

            if let dir = ProcessInfo.processInfo.environment["REVAULTER_SNAPSHOT_DIR"] {
                let data = try #require(rep.representation(using: .png, properties: [:]))
                try data.write(to: URL(fileURLWithPath: dir).appendingPathComponent("\(name)-\(scheme == .dark ? "dark" : "light").png"))
            }
            window.contentView = nil
        }
    }
}
#endif

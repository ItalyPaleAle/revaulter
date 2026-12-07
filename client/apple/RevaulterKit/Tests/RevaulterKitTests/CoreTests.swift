import Foundation
import Revaulter
import Testing
@testable import RevaulterKit

@Suite("Errors")
struct ErrorTests {
    @Test func parsesGoErrorCodes() {
        let error = RevaulterError(NSError(domain: "go", code: 1, userInfo: [NSLocalizedDescriptionKey: "wrong_password: incorrect password"]))
        #expect(error.code == .wrongPassword)
        #expect(error.detail == "incorrect password")
        #expect(error.message == "That password isn't right.")
    }

    @Test func mapsEveryGoCode() {
        let codes: [(String, RevaulterError.Code)] = [
            (MobileErrorCodePasswordRequired, .passwordRequired),
            (MobileErrorCodeWrongPassword, .wrongPassword),
            (MobileErrorCodeLocked, .locked),
            (MobileErrorCodeSignedOut, .signedOut),
            (MobileErrorCodeNoAccount, .noAccount),
            (MobileErrorCodeAccountExists, .accountExists),
            (MobileErrorCodeDeviceLoginFailed, .deviceLoginFailed),
            (MobileErrorCodeNotPinned, .notPinned),
            (MobileErrorCodeAnchorMismatch, .anchorMismatch),
            (MobileErrorCodeStoredKeysMismatch, .storedKeysMismatch),
            (MobileErrorCodeLastPasskey, .lastPasskey),
            (MobileErrorCodeOwnCredential, .ownCredential),
            (MobileErrorCodePairingCanceled, .pairingCanceled),
            (MobileErrorCodePairingExpired, .pairingExpired),
            (MobileErrorCodeInvalidPairingPayload, .invalidPairingPayload),
            (MobileErrorCodeRequestMismatch, .requestMismatch),
            (MobileErrorCodeRequestUndecryptable, .requestUndecryptable),
            (MobileErrorCodeInvalidVerificationCode, .invalidVerificationCode),
            (MobileErrorCodeAuthenticationFailed, .authenticationFailed),
            (MobileErrorCodeSecureEnclaveUnavailable, .secureEnclaveUnavailable),
            (MobileErrorCodeKeychain, .keychain),
            (MobileErrorCodeCanceled, .canceled),
            (MobileErrorCodeTimeout, .timeout),
            (MobileErrorCodeUnauthorized, .unauthorized),
            (MobileErrorCodeRateLimited, .rateLimited),
            (MobileErrorCodeServer, .server),
            (MobileErrorCodeOther, .other),
        ]
        for (goCode, code) in codes {
            let error = RevaulterError(NSError(domain: "go", code: 1, userInfo: [NSLocalizedDescriptionKey: "\(goCode): detail"]))
            #expect(error.code == code, "\(goCode)")
            #expect(!error.message.isEmpty)
            #expect(error.code.rawValue == goCode)
        }
    }

    @Test func keepsUncodedMessages() {
        let error = RevaulterError(NSError(domain: "x", code: 1, userInfo: [NSLocalizedDescriptionKey: "plain failure"]))
        #expect(error.code == .other)
        #expect(error.message == "plain failure")
    }

    @Test func cancellationIsSilent() {
        #expect(RevaulterError(CancellationError()).isCancellation)
        #expect(RevaulterError(URLError(.cancelled)).isCancellation)
    }

    @Test func goRunConvertsErrorsAndCancels() async {
        await #expect(throws: RevaulterError(code: .locked, detail: "account is locked")) {
            try await Go.run { _ in
                throw NSError(domain: "go", code: 1, userInfo: [NSLocalizedDescriptionKey: "locked: account is locked"])
            }
        }

        let value = try? await Go.run { _ in 42 }
        #expect(value == 42)
    }
}

@Suite("Stores")
struct StoreTests {
    @Test func accountKeysRoundTrip() {
        let key = AccountKey(server: "https://vault.example.com", userID: "user-1")
        #expect(AccountKey(storageName: key.storageName) == key)
        #expect(key.host == "vault.example.com")
        #expect(AccountKey(storageName: "no newline") == nil)
    }

    @Test func accountStoreListsPairedAccounts() throws {
        let items = InMemoryItemStore()
        let store = KeychainAccountStore(store: items)
        try store.save("https://a.example.com", userID: "u1", stateJSON: #"{"credentialId":"c1"}"#)
        try store.save("https://b.example.com", userID: "u2", stateJSON: #"{"credentialId":"c2"}"#)

        var error: NSError?
        #expect(store.load("https://a.example.com", userID: "u1", error: &error) == #"{"credentialId":"c1"}"#)
        #expect(store.load("https://a.example.com", userID: "nobody", error: &error) == "")
        #expect(error == nil)
        #expect(Set(try store.pairedAccounts()) == [AccountKey(server: "https://a.example.com", userID: "u1"), AccountKey(server: "https://b.example.com", userID: "u2")])

        try store.delete("https://a.example.com", userID: "u1")
        #expect(try store.pairedAccounts() == [AccountKey(server: "https://b.example.com", userID: "u2")])
    }

    @Test func pinStoreKeepsPinsPerAccount() throws {
        let items = InMemoryItemStore()
        let pins = KeychainPinStore(store: items)
        try pins.setPin("https://a.example.com", userID: "u1", fingerprint: String(repeating: "ab", count: 32))

        var error: NSError?
        #expect(pins.getPin("https://a.example.com", userID: "u1", error: &error) == String(repeating: "ab", count: 32))
        #expect(pins.getPin("https://a.example.com", userID: "u2", error: &error) == "")
        try pins.deletePin("https://a.example.com", userID: "u1")
        #expect(pins.getPin("https://a.example.com", userID: "u1", error: &error) == "")
        #expect(error == nil)
    }

    @Test func storeErrorsReachTheGoCore() throws {
        let store = KeychainAccountStore(store: FailingItemStore())
        var error: NSError?
        #expect(store.load("https://a.example.com", userID: "u1", error: &error) == "")
        #expect(error != nil)
    }
}

private struct FailingItemStore: SecureItemStore {
    func data(service: String, account: String) throws -> Data? {
        throw KeychainError(status: errSecInteractionNotAllowed)
    }

    func set(_ data: Data, service: String, account: String) throws {
        throw KeychainError(status: errSecInteractionNotAllowed)
    }

    func remove(service: String, account: String) throws {
        throw KeychainError(status: errSecInteractionNotAllowed)
    }

    func accounts(service: String) throws -> [String] {
        throw KeychainError(status: errSecInteractionNotAllowed)
    }
}

@Suite("Client")
struct ClientTests {
    /// A pairing payload with zeroed secrets, in the format the web app shows
    static func pairingPayload(server: String = "https://Vault.Example.com", userID: String = "user-1") -> String {
        let body = [
            "server=\(server)",
            "userId=\(userID)",
            "sessionId=\(Data(count: 16).base64URL)",
            "secret=\(Data(count: 32).base64URL)",
            "anchorFingerprint=\(String(repeating: "7f", count: 32))",
            "v=1",
        ].joined(separator: "\n")
        return "revaulter-pair:" + Data(body.utf8).base64URL
    }

    @Test func opensNoAccountsOnAnEmptyKeychain() async throws {
        let services = try AppServices(keyStorage: .simulatorSoftwareKeys, itemStore: InMemoryItemStore())
        let model = await AppModel(services: services, settings: AppSettings(defaults: UserDefaults(suiteName: "revaulter.tests.\(UUID())")!))
        await model.loadAccounts()
        #expect(await model.accounts.isEmpty)

        let client = services.client
        let error = await #expect(throws: RevaulterError.self) {
            try await Go.run { _ in
                try client.open("https://vault.example.com", userID: "user-1")
            }
        }
        #expect(error?.code == .noAccount)
    }

    @Test @MainActor func inspectsPairingPayloads() async throws {
        let items = InMemoryItemStore()
        let services = try AppServices(keyStorage: .simulatorSoftwareKeys, itemStore: items)
        let join = JoinModel(services: services) { _ in }

        await join.inspect(Self.pairingPayload())
        guard case .review(let details) = join.step else {
            Issue.record("expected the review step, got \(join.step)")
            return
        }
        #expect(details.server == "https://vault.example.com")
        #expect(details.userID == "user-1")
        #expect(details.anchorFingerprint.hasPrefix("7F7F 7F7F"))
        #expect(!details.alreadyPaired)

        // A paired account can't be paired again
        join.startOver()
        try items.set(Data(#"{"credentialId":"c1","keyHandles":"AQI="}"#.utf8), service: KeychainAccountStore.service, account: AccountKey(server: "https://vault.example.com", userID: "user-1").storageName)
        await join.inspect(Self.pairingPayload())
        #expect(join.step == .enterPayload)
        #expect(join.inputError?.code == .accountExists)

        // Links work too, and anything else is refused
        join.startOver()
        await join.inspect("revaulter://pair/" + Self.pairingPayload(userID: "user-2").dropFirst("revaulter-pair:".count))
        #expect(join.inputError == nil)
        join.startOver()
        await join.inspect("https://vault.example.com")
        #expect(join.inputError?.code == .invalidPairingPayload)
        #expect(join.step == .enterPayload)

        // Keychain errors stay distinguishable from invalid pairing codes
        let failingServices = try AppServices(keyStorage: .simulatorSoftwareKeys, itemStore: FailingItemStore())
        let failingJoin = JoinModel(services: failingServices) { _ in }
        await failingJoin.inspect(Self.pairingPayload())
        #expect(failingJoin.inputError?.code == .keychain)
    }

    @Test @MainActor func openURLValidatesPairLinksAndProtectsBusyJoin() async throws {
        let services = try AppServices(keyStorage: .simulatorSoftwareKeys, itemStore: InMemoryItemStore())
        let model = AppModel(services: services, settings: AppSettings(defaults: UserDefaults(suiteName: "revaulter.tests.\(UUID())")!))

        // Unrelated revaulter:// URLs are ignored
        model.handleOpenURL(URL(string: "revaulter://settings")!)
        #expect(model.join == nil)
        model.handleOpenURL(URL(string: "revaulter://pair/")!)
        #expect(model.join == nil)

        // Valid revaulter://pair/<token> opens the join flow
        let token = Self.pairingPayload().dropFirst("revaulter-pair:".count)
        model.handleOpenURL(URL(string: "revaulter://pair/\(token)")!)
        let join = try #require(model.join)
        let details = PairingDetails(payload: Self.pairingPayload(), server: "https://vault.example.com", userID: "user-1", anchorFingerprint: "7F7F", alreadyPaired: false)
        join.preview(.checkCode(details, code: "123 456"))

        // Incoming links never abort an active code check
        let otherToken = Self.pairingPayload(userID: "attacker").dropFirst("revaulter-pair:".count)
        model.handleOpenURL(URL(string: "revaulter://pair/\(otherToken)")!)
        #expect(join.step == .checkCode(details, code: "123 456"))

        // Nor do they replace the server and anchor the user is reviewing
        join.preview(.review(details))
        model.handleOpenURL(URL(string: "revaulter://pair/\(otherToken)")!)
        #expect(join.step == .review(details))
    }
}

@Suite("Models")
struct ModelTests {
    @Test func decodesRequestsAndKeepsTheirJSON() throws {
        let json = #"{"state":"s1","status":"pending","operation":"sign","userId":"u1","keyLabel":"release-signing","algorithm":"ES256","requestor":"203.0.113.7","date":1700000000,"expiry":1700000300,"note":"v2.9.0 release"}"#
        let request = try ListedRequest(json: json)
        #expect(request.json == json)
        #expect(request.summary.isPending)
        #expect(request.summary.keyLabel == "release-signing")
        #expect(request.summary.expiresAt.timeIntervalSince(request.summary.createdAt) == 300)
    }

    @Test func decodesSessionInfoWithNulls() throws {
        let json = #"{"authenticated":true,"userId":"u1","displayName":"Alex","requestKey":"rk","requestKeyEnabled":true,"requestOidcEnabled":false,"requestOidcIssuers":null,"anchorFingerprint":"ab","wrappedKeyEpoch":3,"allowedIps":null,"ttl":900,"credentialWrappedKeyEpoch":3,"pubkeyBundleVersion":3}"#
        let info = try JSONCoding.decode(SessionInfo.self, from: json)
        #expect(info.displayName == "Alex")
        #expect(info.allowedIps == nil)
    }

    @Test func encodesNewIssuersWithEveryField() throws {
        let json = try JSONCoding.encode(NewOIDCIssuer(issuer: "https://token.actions.githubusercontent.com", audience: "revaulter", subject: "repo:o/r:ref:refs/heads/main"))
        let object = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: String]
        #expect(object?.keys.sorted() == ["audience", "displayName", "issuer", "jwksUrl", "subject"])
    }

    @Test func formatsPairingCodesAndIDs() {
        #expect(PairingCode.format("482913") == "482 913")
        #expect(shortID("kX3vAAAAAAAAAAAA9QeA") == "kX3v…9QeA")
        #expect(Fingerprint.format(String(repeating: "ab", count: 32)).hasPrefix("ABAB ABAB ABAB ABAB"))
    }
}

@Suite("Locking")
struct LockTests {
    @Test func locksFiveSecondsAfterBackground() {
        let policy = LockPolicy(idleTimeout: 600)
        let start = Date()
        #expect(!policy.shouldLockAfterBackground(since: start, now: start.addingTimeInterval(4.9)))
        #expect(policy.shouldLockAfterBackground(since: start, now: start.addingTimeInterval(5)))
    }

    @Test func locksWhenIdle() {
        let start = Date()
        #expect(!LockPolicy(idleTimeout: 600).shouldLockForIdle(lastActivity: start, now: start.addingTimeInterval(599)))
        #expect(LockPolicy(idleTimeout: 600).shouldLockForIdle(lastActivity: start, now: start.addingTimeInterval(600)))
        #expect(!LockPolicy(idleTimeout: nil).shouldLockForIdle(lastActivity: start, now: start.addingTimeInterval(86400)))
    }

    @Test @MainActor func settingsDefaultToTenMinutes() {
        let defaults = UserDefaults(suiteName: "revaulter.tests.\(UUID())")!
        let settings = AppSettings(defaults: defaults)
        #expect(settings.idleLockMinutes == 10)
        #expect(settings.idleTimeout == 600)
        #expect(!settings.confirmApprovalsWithBiometrics)
        #expect(settings.verificationCodeAsEmoji)

        settings.idleLockMinutes = 0
        #expect(AppSettings(defaults: defaults).idleTimeout == nil)
    }

    @Test @MainActor func multiSceneBackgroundDoesNotObscureActiveScene() throws {
        let services = try AppServices(keyStorage: .simulatorSoftwareKeys, itemStore: InMemoryItemStore())
        let model = AppModel(services: services, settings: AppSettings(defaults: UserDefaults(suiteName: "revaulter.tests.\(UUID())")!))
        let first = UUID()
        let second = UUID()

        model.scenePhaseChanged(sceneID: first, to: .active)
        model.scenePhaseChanged(sceneID: second, to: .active)
        #expect(!model.isObscured)

        // Closing or backgrounding a secondary scene leaves the active scene unobscured
        model.scenePhaseChanged(sceneID: second, to: .background)
        #expect(!model.isObscured)

        model.sceneRemoved(sceneID: second)
        #expect(!model.isObscured)

        model.scenePhaseChanged(sceneID: first, to: .background)
        #expect(model.isObscured)
    }
}

extension Data {
    var base64URL: String {
        base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
    }
}

import CryptoKit
import Foundation
import Testing
@testable import RevaulterKit

/// End-to-end tests of the app's models against a real server, which tools/e2e-app-harness runs with an existing client and the CLI
/// Each test starts its own harness, so each runs against a fresh server and user
@Suite(
    "App end to end",
    .serialized,
    .enabled(if: Harness.binaryPath != nil, "Set REVAULTER_E2E_HARNESS to the e2e-app-harness binary; `make test-apple-e2e` does it"),
    .timeLimit(.minutes(5))
)
@MainActor
struct AppEndToEndTests {
    @Test("Join by pairing and unlock without a password")
    func joinWithoutPassword() async throws {
        let harness = try await Harness.start()
        let app = try AppFixture()

        let account = try await app.pair(with: harness)
        // Without a password, the app unlocks right after pairing using the single pairing prompt
        try await waitUntil("the account to unlock") { account.isUnlocked }
        #expect(app.promptCount == 1)
        #expect(account.hasSession)
        #expect(account.passwordRequirement == .notRequired)
        #expect(app.model.activeKey == account.key)
        #expect(account.anchorFingerprint() == Fingerprint.format(harness.anchorFingerprint))

        // Locking invalidates the prompt, so unlocking again asks once more
        app.model.lockActiveAccount()
        #expect(!account.isUnlocked)
        try await account.unlock(password: "")
        #expect(account.isUnlocked)
        #expect(app.promptCount == 2)
    }

    @Test("Join by pairing, then unlock with the account password and refuse a wrong one")
    func joinWithPassword() async throws {
        let harness = try await Harness.start(password: "correct horse")
        let app = try AppFixture()

        let account = try await app.pair(with: harness)
        // The app's first unlock attempt needs the password, so the account stays locked
        try await waitUntil("the app to ask for the password") { account.passwordRequirement == .required }
        #expect(!account.isUnlocked)

        let wrong = await #expect(throws: RevaulterError.self) {
            try await account.unlock(password: "battery staple")
        }
        #expect(wrong?.code == .wrongPassword)
        #expect(!account.isUnlocked)

        let missing = await #expect(throws: RevaulterError.self) {
            try await account.unlock(password: "")
        }
        #expect(missing?.code == .passwordRequired)

        try await account.unlock(password: "correct horse")
        #expect(account.isUnlocked)
    }

    @Test("Approve encrypt, decrypt, and sign requests from the live stream, and decline one")
    func approveAndDeclineRequests() async throws {
        let harness = try await Harness.start()
        let app = try AppFixture()
        let account = try await app.pair(with: harness)
        try await waitUntil("the account to unlock") { account.isUnlocked }
        try await waitUntil("the live request stream") { account.streamStatus == .live }

        // Encrypt
        let plaintext = Data("the launch codes".utf8).base64URL
        let encrypted = try await approve(account, harness, [
            "operation": "encrypt",
            "keyLabel": "backups",
            "algorithm": "A256GCM",
            "value": plaintext,
            "note": "nightly backup",
        ])
        #expect(encrypted["value"]?.isEmpty == false)
        #expect(encrypted["nonce"]?.isEmpty == false)

        // Decrypt what the app encrypted, which proves the CLI got a working ciphertext
        let decrypted = try await approve(account, harness, [
            "operation": "decrypt",
            "keyLabel": "backups",
            "algorithm": "A256GCM",
            "value": encrypted["value"] ?? "",
            "nonce": encrypted["nonce"] ?? "",
            "tag": encrypted["tag"] ?? "",
        ])
        #expect(decrypted["value"] == plaintext)

        // Sign: the harness verifies each signature with the key its own device derives
        let message = Data("v2.9.0 release".utf8)
        _ = try await approve(account, harness, [
            "operation": "sign",
            "keyLabel": "release-signing",
            "algorithm": "ES256",
            "value": Data(SHA256.hash(data: message)).base64URL,
        ], expectVerified: true)
        _ = try await approve(account, harness, [
            "operation": "sign",
            "keyLabel": "ssh-laptop",
            "algorithm": "Ed25519",
            "value": message.base64URL,
        ], expectVerified: true)

        // Decline
        let request = try await harness.request([
            "operation": "encrypt",
            "keyLabel": "backups",
            "algorithm": "A256GCM",
            "value": plaintext,
        ])
        let state = try #require(request.state)
        let listed = try await eventually("the request in the app") { account.requests.first { $0.id == state } }
        await account.decline(listed)
        #expect(account.actionStates[state] == .declined)
        let result = try await harness.result(of: state)
        #expect(result.status == "declined")
    }

    @Test("Derive an ML-DSA signing key in the app, then approve a sign request for it")
    func mldsaSigningKey() async throws {
        let harness = try await Harness.start()
        let app = try AppFixture()
        let account = try await app.pair(with: harness)
        try await waitUntil("the account to unlock") { account.isUnlocked }
        try await waitUntil("the live request stream") { account.streamStatus == .live }

        // The app lists every algorithm the Go core accepts, including ML-DSA
        #expect(Go.signingAlgorithms.contains("ML-DSA-87"))

        // ML-DSA sign requests need the key on the server first, so the CLI can compute μ with its public key
        let derived = try await account.deriveSigningKey(label: "pq-release", algorithm: "ML-DSA-87")
        #expect(derived.algorithm == "ML-DSA-87")
        #expect(derived.jwk?["kty"] == "AKP")
        #expect(derived.jwkJSON?.contains("\"alg\" : \"ML-DSA-87\"") == true)
        #expect(derived.sshPublicKey?.isEmpty ?? true)

        // The public key the app shows for a stored key is derived locally, and matches the one it registered
        let local = try await account.signingPublicKey(label: "pq-release", algorithm: "ML-DSA-87")
        #expect(local.id == derived.id)
        #expect(local.pem == derived.pem)
        let stored = try await account.signingKeyDetail(id: derived.id)
        #expect(stored.pem == local.pem)

        // The harness verifies the signature as a pure ML-DSA-87 signature of the message
        _ = try await approve(account, harness, [
            "operation": "sign",
            "keyLabel": "pq-release",
            "algorithm": "ML-DSA-87",
            "message": Data("v3 release".utf8).base64URL,
        ], expectVerified: true)
    }

    @Test("A sensitive action from the app is confirmed with a device signature")
    func sensitiveActions() async throws {
        let harness = try await Harness.start()
        let app = try AppFixture()
        let account = try await app.pair(with: harness)
        try await waitUntil("the account to unlock") { account.isUnlocked }

        try await account.updateDisplayName("Alex E2E")
        // Changing the allowed IPs needs a confirmation signed by the device's keys
        let stored = try await account.setAllowedIPs(["127.0.0.1/32", "::1/128"])
        #expect(stored.count == 2)

        try harness.send(["cmd": "info"])
        let info = try await harness.next("info")
        #expect(info.displayName == "Alex E2E")
        #expect(info.allowedIps?.contains { $0.hasPrefix("127.0.0.1") } == true)

        // Requests from the harness's CLI, on 127.0.0.1, still reach the app
        let request = try await harness.request([
            "operation": "encrypt",
            "keyLabel": "backups",
            "algorithm": "A256GCM",
            "value": Data("still allowed".utf8).base64URL,
        ])
        let state = try #require(request.state)
        let listed = try await eventually("the request in the app") { account.requests.first { $0.id == state } }
        await account.decline(listed)

        try await account.setAllowedIPs([])
        try harness.send(["cmd": "info"])
        let cleared = try await harness.next("info")
        #expect(cleared.allowedIps?.isEmpty ?? true)
    }

    @Test("A password change from the existing client re-wraps the app's device")
    func passwordChangedElsewhere() async throws {
        let harness = try await Harness.start(password: "first-pw")
        let app = try AppFixture()
        let account = try await app.pair(with: harness)
        try await waitUntil("the app to ask for the password") { account.passwordRequirement == .required }
        try await account.unlock(password: "first-pw")

        try harness.send(["cmd": "changePassword", "password": "second-pw"])
        let changed = try await harness.next("passwordChanged")
        #expect(changed.rewrapped?.contains(account.credentialID) == true)

        // The wrappers in memory are for the old password, so unlocking signs in again and gets the new ones
        app.model.lockActiveAccount()
        let old = await #expect(throws: RevaulterError.self) {
            try await account.unlock(password: "first-pw")
        }
        #expect(old?.code == .wrongPassword)
        try await account.unlock(password: "second-pw")
        #expect(account.isUnlocked)
        #expect(!account.wrapperStale)

        // Unlocking again uses the new wrappers held in memory
        app.model.lockActiveAccount()
        try await account.unlock(password: "second-pw")

        // After a restart, the app signs in with the device keys and unwraps with the new password
        try app.restart()
        let restarted = try #require(app.model.activeAccount)
        #expect(restarted.key == account.key)
        #expect(!restarted.hasSession)
        #expect(!restarted.isUnlocked)
        try await restarted.unlock(password: "second-pw")
        #expect(restarted.isUnlocked)
        #expect(restarted.hasSession)
    }

    @Test("A password change from the app re-wraps the existing client's device")
    func passwordChangedByApp() async throws {
        let harness = try await Harness.start()
        let app = try AppFixture()
        let account = try await app.pair(with: harness)
        try await waitUntil("the account to unlock") { account.isUnlocked }

        let credentials = try await account.credentials()
        #expect(credentials.contains { $0.isDevice && $0.credentialId == harness.deviceCredentialID })
        #expect(credentials.contains { $0.isPasskey })

        let result = try await account.changePassword("app-pw", deviceCredentialIDs: [harness.deviceCredentialID])
        #expect(result.rewrapped.contains(harness.deviceCredentialID))
        #expect(result.skipped.isEmpty)
        #expect(account.passwordRequirement == .required)

        // The harness's device unlocks with the new password, and needs it
        try harness.send(["cmd": "unlock", "password": "app-pw"])
        _ = try await harness.next("unlocked")
        try harness.send(["cmd": "unlock", "password": ""])
        let refused = try await harness.nextError()
        #expect(refused.errorCode == "password_required")

        // So does the app
        app.model.lockActiveAccount()
        try await account.unlock(password: "app-pw")
        #expect(account.isUnlocked)
    }

    @Test("Sign out and sign back in, then remove the account from the device")
    func signOutAndRemove() async throws {
        let harness = try await Harness.start()
        let app = try AppFixture()
        let account = try await app.pair(with: harness)
        try await waitUntil("the account to unlock") { account.isUnlocked }

        await account.signOut()
        #expect(!account.hasSession)
        #expect(!account.isUnlocked)
        #expect(account.streamStatus == .offline)

        // Signing back in only needs the device keys
        try await account.unlock(password: "")
        #expect(account.isUnlocked)
        #expect(account.hasSession)

        let credentialID = account.credentialID
        try harness.send(["cmd": "credentials"])
        let before = try await harness.next("credentials")
        #expect(before.credentials?.contains { $0.credentialId == credentialID } == true)

        try await app.model.removeFromDevice(account)
        #expect(app.model.accounts.isEmpty)
        #expect(try app.items.accounts(service: KeychainAccountStore.service).isEmpty)
        #expect(try app.items.accounts(service: KeychainPinStore.service).isEmpty)

        try harness.send(["cmd": "credentials"])
        let after = try await harness.next("credentials")
        #expect(after.credentials?.contains { $0.credentialId == credentialID } == false)
        #expect(after.credentials?.contains { $0.credentialId == harness.deviceCredentialID } == true)
    }

    @Test("Two accounts on two servers, with one unlocked at a time")
    func twoAccounts() async throws {
        let first = try await Harness.start(userID: "user-first")
        let second = try await Harness.start(userID: "user-second")
        let app = try AppFixture()

        let a = try await app.pair(with: first)
        try await waitUntil("the first account to unlock") { a.isUnlocked }
        let b = try await app.pair(with: second)
        try await waitUntil("the second account to unlock") { b.isUnlocked }

        // Pairing the second account locked the first one
        #expect(app.model.accounts.count == 2)
        #expect(app.model.activeKey == b.key)
        #expect(!a.isUnlocked)
        #expect(a.hasSession)

        // Switching back locks the second account and asks to unlock the first
        app.model.select(a)
        #expect(app.model.activeKey == a.key)
        #expect(!b.isUnlocked)
        #expect(a.wantsUnlockPrompt)
        try await a.unlock(password: "")
        #expect(a.isUnlocked)
        #expect(!b.isUnlocked)

        // The locked account keeps its session and live stream, so its pending count stays current
        try await waitUntil("the second account's stream") { b.streamStatus == .live }
        let request = try await second.request([
            "operation": "encrypt",
            "keyLabel": "backups",
            "algorithm": "A256GCM",
            "value": Data("for the second account".utf8).base64URL,
        ])
        let state = try #require(request.state)
        try await waitUntil("the request in the locked account") { b.pendingCount == 1 }
        #expect(a.pendingCount == 0)
        // A locked account doesn't decrypt its requests
        #expect(b.openStates[state] == nil)

        app.model.select(b)
        try await b.unlock(password: "")
        #expect(!a.isUnlocked)
        let listed = try #require(b.requests.first { $0.id == state })
        await b.decline(listed)
        let result = try await second.result(of: state)
        #expect(result.status == "declined")
    }

    @Test("Pair a new device from the app, and cancel an abandoned invite")
    func inviteDeviceFromApp() async throws {
        let harness = try await Harness.start(password: "pair-pw")
        let app = try AppFixture()
        let account = try await app.pair(with: harness)
        try await waitUntil("the app to ask for the password") { account.passwordRequirement == .required }
        try await account.unlock(password: "pair-pw")

        // Dismissing an open pairing sheet cancels the server session so another can start right away
        let abandoned = PairDeviceModel(account: account)
        let abandonedTask = Task {
            await abandoned.start()
        }
        _ = try await eventually("the first invite") { () -> DeviceInvite? in
            if case .waitingForDevice(let invite) = abandoned.step {
                return invite
            }
            return nil
        }
        await abandoned.cancelIfNeeded()
        abandonedTask.cancel()

        // Pair a new device from the app using PairDeviceModel
        let pairer = PairDeviceModel(account: account)
        let startTask = Task {
            await pairer.start()
        }
        let invite = try await eventually("the pairing invite") { () -> DeviceInvite? in
            if case .waitingForDevice(let invite) = pairer.step {
                return invite
            }
            return nil
        }

        try harness.send(["cmd": "join", "payload": invite.link, "deviceName": "Second iPad"])
        let joined = try await harness.next("joined")
        let invitedDevice = try await eventually("the confirming step") { () -> InvitedDevice? in
            if case .confirming(_, let device) = pairer.step {
                return device
            }
            return nil
        }
        #expect(invitedDevice.code == joined.code)
        await startTask.value

        // Wrong password stays on the confirming step
        pairer.password = "wrong-pw"
        await pairer.confirm()
        #expect(pairer.confirmError?.code == .wrongPassword)

        // Right password wraps the keys and the new device unlocks with them
        pairer.password = "pair-pw"
        pairer.deviceName = "Renamed iPad"
        await pairer.confirm()
        guard case .done(let pairedName) = pairer.step else {
            Issue.record("Expected the done step, got \(pairer.step)")
            return
        }
        #expect(pairedName == "Renamed iPad")

        let completed = try await harness.next("joinCompleted")
        #expect(completed.credentialId?.isEmpty == false)
        let credentials = try await account.credentials()
        #expect(credentials.contains { $0.credentialId == completed.credentialId && $0.displayName == "Renamed iPad" })
    }

    // MARK: - Helpers

    /// Sends a request from the CLI, checks the app shows it with the CLI's verification code, approves it, and returns the CLI's decrypted result
    private func approve(_ account: AccountModel, _ harness: Harness, _ fields: [String: String], expectVerified: Bool = false) async throws -> [String: String] {
        let request = try await harness.request(fields)
        let state = try #require(request.state)

        // The live stream shows the new request
        let listed = try await eventually("the request in the app") { account.requests.first { $0.id == state } }
        #expect(listed.summary.operation == fields["operation"])
        #expect(listed.summary.keyLabel == fields["keyLabel"])
        #expect(listed.summary.note == fields["note"])

        // The verification code the app shows is the one the CLI set
        let opened = try await eventually("the decrypted request") { () throws -> OpenedRequest? in
            switch account.openStates[state] {
            case .ready(let opened):
                return opened
            case .failed(let error):
                throw error
            default:
                return nil
            }
        }
        #expect(opened.codeText == request.code)
        #expect(opened.codeEmoji == request.codeEmoji)

        await account.approve(listed)
        if case .failed(let error) = account.actionStates[state] {
            Issue.record("Approving failed: \(error.message)")
        }
        #expect(account.actionStates[state] == .approved)

        let result = try await harness.result(of: state)
        #expect(result.status == "approved", "\(result.error ?? "")")
        if expectVerified {
            #expect(result.verified == true)
        }
        return try #require(result.result)
    }
}

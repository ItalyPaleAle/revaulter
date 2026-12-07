import Foundation
import Observation
internal import Revaulter

/// A pairing session this account opened for another device
public final class DeviceInvite: Sendable {
    let invite: MobileInvite
    /// The text the QR code encodes
    public let payload: String
    /// The revaulter://pair link for a Mac
    public let link: String
    public let expiresAt: Date

    init(invite: MobileInvite) {
        self.invite = invite
        self.payload = invite.payload()
        self.link = invite.link()
        self.expiresAt = Date(timeIntervalSince1970: TimeInterval(invite.expiresAt()))
    }

    /// Waits for the new device's hello, then returns its name and the code both screens show
    func waitForDevice() async throws(RevaulterError) -> InvitedDevice {
        let invite = self.invite
        let device = try await Go.run { canceler in
            try invite.wait(forDevice: canceler)
        }
        return InvitedDevice(name: device.name, credentialID: device.credentialID, code: device.code)
    }

    /// Wraps the account keys for the new device and completes pairing
    func confirm(password: String, deviceName: String) async throws(RevaulterError) {
        let invite = self.invite
        try await Go.run { canceler in
            try invite.confirm(password, displayName: deviceName, canceler: canceler)
        }
    }

    func cancel() async {
        let invite = self.invite
        _ = try? await Go.run { canceler in
            try invite.cancel(canceler)
        }
    }
}

public struct InvitedDevice: Sendable, Hashable {
    public let name: String
    public let credentialID: String
    public let code: String
}

/// Formats a 6-digit pairing code as two groups of three
enum PairingCode {
    static func format(_ code: String) -> String {
        guard code.count == 6 else {
            return code
        }
        return String(code.prefix(3)) + " " + String(code.suffix(3))
    }
}

/// Pairing a device to this account
@MainActor
@Observable
public final class PairDeviceModel {
    public enum Step {
        case starting
        case waitingForDevice(DeviceInvite)
        case confirming(DeviceInvite, InvitedDevice)
        case finishing
        case done(String)
        case failed(RevaulterError)
    }

    public private(set) var step: Step = .starting
    public var password = ""
    public var deviceName = ""
    public private(set) var confirmError: RevaulterError?

    @ObservationIgnored private var invite: DeviceInvite?
    @ObservationIgnored private var isCanceled = false
    @ObservationIgnored private var isFinished = false
    let account: AccountModel

    public init(account: AccountModel) {
        self.account = account
    }

    public var passwordRequired: Bool {
        account.passwordRequirement == .required
    }

    public func start() async {
        isCanceled = false
        isFinished = false
        confirmError = nil
        step = .starting
        do throws(RevaulterError) {
            let invite = try await account.inviteDevice()
            if isCanceled || Task.isCancelled {
                await invite.cancel()
                return
            }
            self.invite = invite
            step = .waitingForDevice(invite)
            let device = try await invite.waitForDevice()
            if isCanceled || Task.isCancelled {
                await cancel()
                return
            }
            deviceName = device.name
            step = .confirming(invite, device)
        } catch {
            if !error.isCancellation {
                step = .failed(error)
            } else {
                await cancel()
            }
        }
    }

    public func confirm() async {
        guard case .confirming(let invite, let device) = step else {
            return
        }
        confirmError = nil
        step = .finishing
        do throws(RevaulterError) {
            let name = deviceName.trimmingCharacters(in: .whitespacesAndNewlines)
            try await invite.confirm(password: password, deviceName: name)
            password = ""
            isFinished = true
            self.invite = nil
            step = .done(name.isEmpty ? device.name : name)
        } catch {
            if error.code == .wrongPassword || error.code == .passwordRequired {
                confirmError = error
                step = .confirming(invite, device)
            } else {
                step = .failed(error)
            }
        }
    }

    /// Cancels the pairing session on the server, for example when the codes don't match
    public func cancel() async {
        isCanceled = true
        password = ""
        guard let invite else {
            return
        }
        self.invite = nil
        await invite.cancel()
    }

    /// Cancels any open pairing session when the sheet closes before finishing
    public func cancelIfNeeded() async {
        guard !isFinished else {
            return
        }
        await cancel()
    }

    /// Ends pairing because the codes differ, which means someone else may have scanned the code
    public func rejectCodes() async {
        await cancel()
        step = .failed(RevaulterError(code: .other, detail: String(localized: "Pairing was canceled because the codes didn't match. Start again with a new code, and don't let anyone else see it.")))
    }
}

/// Joining an existing account from a pairing code or link
@MainActor
@Observable
public final class JoinModel {
    public enum Step: Equatable {
        case enterPayload
        case review(PairingDetails)
        case creatingKeys(PairingDetails)
        case waitingForCode(PairingDetails)
        case checkCode(PairingDetails, code: String)
        case failed(RevaulterError)
    }

    public private(set) var step: Step = .enterPayload
    public var deviceName: String
    public private(set) var inputError: RevaulterError?

    @ObservationIgnored private let services: AppServices
    @ObservationIgnored private var joining: MobileJoining?
    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private let onPaired: @MainActor (MobileAccount) async -> Void

    init(services: AppServices, onPaired: @escaping @MainActor (MobileAccount) async -> Void) {
        self.services = services
        self.onPaired = onPaired
        self.deviceName = Platform.defaultDeviceName
    }

    public var canCreateKeys: Bool {
        services.canCreateKeys
    }

    public var usesSoftwareKeys: Bool {
        services.usesSoftwareKeys
    }

    /// True while keys are being created or a pairing session is waiting on the server
    public var isBusy: Bool {
        if task != nil {
            return true
        }
        switch step {
        case .creatingKeys, .waitingForCode, .checkCode:
            return true
        case .enterPayload, .review, .failed:
            return false
        }
    }

    /// True when an incoming pairing link must not replace the flow: while it's busy, and while the user reviews a server and anchor
    /// Otherwise a link opened from elsewhere could swap what the user is about to confirm
    public var ignoresIncomingLinks: Bool {
        if isBusy {
            return true
        }
        if case .review = step {
            return true
        }
        return false
    }

    /// Reads a scanned, pasted, or opened pairing payload without contacting the server
    public func inspect(_ payload: String) async {
        inputError = nil
        let trimmed = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        let client = services.client
        do throws(RevaulterError) {
            let info = try await Go.run { _ in
                try client.inspectPairing(trimmed)
            }
            let details = PairingDetails(
                payload: trimmed,
                server: info.server,
                userID: info.userID,
                anchorFingerprint: Fingerprint.format(info.anchorFingerprint),
                alreadyPaired: info.alreadyPaired
            )
            if details.alreadyPaired {
                inputError = RevaulterError(code: .accountExists, detail: "")
                return
            }
            step = .review(details)
        } catch {
            inputError = error
        }
    }

    /// Creates the four device keys, sends the hello, and waits for the code and the confirmation
    public func join() {
        guard task == nil, case .review(let details) = step else {
            return
        }
        guard services.canCreateKeys else {
            step = .failed(RevaulterError(code: .secureEnclaveUnavailable, detail: ""))
            return
        }

        let name = deviceName.trimmingCharacters(in: .whitespacesAndNewlines)
        task = Task { [weak self] in
            defer {
                self?.task = nil
            }
            await self?.run(details: details, deviceName: name.isEmpty ? Platform.defaultDeviceName : name)
        }
    }

    private func run(details: PairingDetails, deviceName: String) async {
        let client = services.client
        do throws(RevaulterError) {
            // One prompt covers creating the keys, signing the hello, and the first unlock
            try await services.authenticator.authenticate(reason: String(localized: "Create this device's keys for \(details.server)"))
            step = .creatingKeys(details)
            let joining = try await Go.run { canceler in
                try client.join(details.payload, deviceName: deviceName, canceler: canceler)
            }
            self.joining = joining

            step = .waitingForCode(details)
            let code = try await Go.run { canceler in
                try Go.string { error in joining.wait(forCode: canceler, error: error) }
            }
            step = .checkCode(details, code: PairingCode.format(code))

            let account = try await Go.run { canceler in
                try joining.wait(forCompletion: canceler)
            }
            self.joining = nil
            await onPaired(account)
        } catch {
            joining?.destroy()
            joining = nil
            if !error.isCancellation {
                step = .failed(error)
            }
        }
    }

    /// Stops joining and deletes the keys made for it
    public func cancel() {
        task?.cancel()
        task = nil
        joining?.destroy()
        joining = nil
        step = .enterPayload
    }

    public func startOver() {
        cancel()
        inputError = nil
    }

    #if DEBUG
    /// Shows a step directly, for previews and rendering tests
    func preview(_ step: Step) {
        self.step = step
    }
    #endif
}

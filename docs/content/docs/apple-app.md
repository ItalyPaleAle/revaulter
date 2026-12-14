---
title: "iPhone, iPad and Mac app"
weight: 24
---

The Revaulter app lets you approve requests and manage your account from an iPhone, iPad, or Mac. Device keys are stored in the Secure Enclave and the Keychain, and cannot leave the device.

Accounts and passkeys are created in the web app. Everything else works in both the web app and the native app.

## Requirements

- iOS 26 or iPadOS 26, or macOS 26 on a Mac with Apple silicon
- An account on a Revaulter v3 server

## Adding an account

Add an account to the app by pairing it from the web app, or from another device where Revaulter is unlocked. See [Pairing a device](/docs/pairing-a-device/) for the steps.

To add more accounts, including accounts on other servers, use **Switch account → Add account**.

## Locking and approvals

The app locks after 10 minutes of inactivity, 5 seconds after going to the background on iPhone and iPad (or after being hidden on a Mac), and immediately when a Mac sleeps or locks. You can change the idle timeout under **Settings → Lock when idle**.

Before approving a request, check that its verification code matches the one shown by the CLI. On macOS, you can require Touch ID for each approval under **Settings → Confirm each approval with Touch ID**.

Push notifications are not supported; configure [webhook notifications](/docs/what-is-revaulter/#webhook-notifications) on the server for alerts.

## Sign out and removal

Open **Settings** and select your account at the top.

- **Sign out** clears the active session while keeping the device paired, so signing back in only requires Face ID or Touch ID, and your account password if you set one.
- **Remove from this device** deletes the device credential on the server and removes its device keys.

If you can’t unlock the app, choose **Switch account** on the lock screen to remove the account locally. This leaves the credential on the server.

If a device is lost, remove its credential under **Settings → Credentials** in the web app or on another paired device.

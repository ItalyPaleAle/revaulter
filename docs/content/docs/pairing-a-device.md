---
title: "Pairing a device"
weight: 24
---

The Revaulter app for iPhone, iPad, and Mac approves requests like the web app does. Instead of a passkey, it uses keys that never leave the device, so you add it to your account by pairing it from the web app.

## Before you start

- Sign in to the web app. You can only pair a device from a browser that's signed in, since the app can't create an account or add passkeys.
- If your account has a password, have it ready: the device uses the same one.
- The device must be able to reach your Revaulter server.

## Pair the device

1. In the web app, open **Settings → Credentials** and select **Pair a device**. A QR code appears. It works once, and expires after 5 minutes.
2. In the Revaulter app, scan the QR code. On a Mac, select **Copy pairing link** in the web app instead, and paste the link in the app.
3. Both screens show a 6-digit code. Check that the two codes are the same.
4. If they are, enter your account password, if you have one, and select **Pair device**.  
   If they aren't, select **Codes don't match**. Someone else may have scanned your QR code, and pairing stops without adding their device.
5. Unlock the app to start approving requests.

The app shows your server's anchor fingerprint after you scan the QR code, and remembers it. You can compare it with the one under **Settings → User** in the web app.

## Manage your devices

Paired devices are listed under **Settings → Credentials**, below your passkeys. From there you can rename a device, or remove it.

A device's keys never leave it, so a lost device can't be recovered: remove it, then pair a new one.

Every account keeps at least one passkey, so you can't delete your last passkey, even when you have paired devices.

## Changing your password

When you change your password in the web app, your paired devices are updated in the same step, and unlock with the new password. Your other passkeys keep their current password until you sign in with each of them and change it.

If the web app can't verify a device's keys, it doesn't update that device and tells you which one it skipped. Remove that device, then pair it again.

## How pairing stays secure

- The QR code contains a secret that never reaches the server. Both your browser and the device use it to check every message that the server passes between them.
- The 6-digit codes only match when both screens talked to each other. Comparing them protects you even if someone else photographed your QR code.
- The device only trusts the server keys signed by your account's anchor, whose fingerprint the QR code includes.

For the details, see [Cryptography architecture](/docs/crypto-architecture/#pairing).

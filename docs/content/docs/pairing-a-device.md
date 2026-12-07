---
title: "Pairing a device"
weight: 25
---

The [Revaulter app for iPhone, iPad, and Mac](/docs/apple-app/) approves requests like the web app does. Instead of a passkey, it uses keys that never leave the device, so you add it to your account by pairing it from a device that's already signed in.

## Before you start

- Sign in to the web app, or unlock Revaulter on a device you already paired. The app can't create an account or add passkeys, so your first device always pairs from the web app.
- If your account has a password, have it ready: the device uses the same one.
- The device must be able to reach your Revaulter server.

## Pair the device

1. On the signed-in device, open **Settings → Credentials** and select **Pair a device**. A QR code appears. It works once, and expires after 5 minutes.
2. On the new device, open Revaulter and scan the QR code. On a Mac, select **Copy pairing link** on the signed-in device instead, and paste the link in the app.
3. Confirm with Face ID or Touch ID on the new device.
4. Both screens show a 6-digit code. Check that the two codes are the same.
5. If they are, enter your account password on the signed-in device, if you have one, and select **Pair device**.  
   If they aren't, select **Codes don't match**. Someone else may have scanned your QR code, and pairing stops without adding their device.

The new device then unlocks and starts showing requests. If your account has a password, enter it to unlock.

Keep the QR code and the pairing link private.

The app shows your server's anchor fingerprint after you scan the QR code, and remembers it. You can compare it with the one under **Settings → User** in the web app.

## Manage your devices

Paired devices are listed under **Settings → Credentials**, below your passkeys, in the web app and in the app. From there you can rename a device, or remove it.

A device's keys never leave it, so a lost device can't be recovered: remove it, then pair a new one.

Every account keeps at least one passkey, so you can't delete your last passkey, even when you have paired devices.

## Changing your password

When you change your password in the web app or the app, your paired devices are updated in the same step, and unlock with the new password. In the app, you can choose which devices to update. Your passkeys keep their current password until you sign in with each of them in the web app and change it.

If a device's keys can't be verified, it isn't updated, and you're told which one was skipped. Remove that device, then pair it again.

## How pairing stays secure

- The QR code contains a secret that never reaches the server. Both the signed-in device and the new device use it to check every message that the server passes between them.
- The 6-digit codes only match when both screens talked to each other. Comparing them protects you even if someone else photographed your QR code.
- The signed-in device signs its part of the code with your account's anchor, so even a compromised server that saw your QR code can't make the codes match.
- The device only trusts the server keys signed by your account's anchor, whose fingerprint the QR code includes.

For the details, see [Cryptography architecture](/docs/crypto-architecture/#pairing).

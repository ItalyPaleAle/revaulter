---
title: "Upgrading to v3"
weight: 28
---

This page explains how to upgrade a Revaulter server, and the clients that use it, from v2 to v3.

v3 changes how requests and responses are encrypted, so v2 clients can't send requests to a v3 server, and v3 clients can't send requests to a v2 server. Upgrade the server and all clients (including the Revaulter CLI, revaulter-edit, or clients that implement the Go SDK) at the same time.

## Before you upgrade

- **Security keys without a PIN:** v3 requires user verification (a PIN or biometric) to sign in. Security keys without a PIN return a different secret once the browser verifies the user, so they can't unlock your keys after the upgrade. If you currently sign in with one in v2, add another passkey that verifies you, such as a security key with a PIN or a platform passkey, under **Settings → Passkeys** _before_ you upgrade.
- **Open registration:** in v3, when `disableSignup` isn't set, only the first account can be created. If anyone should still be able to create an account, set `disableSignup: false`.
- **Session signing key:** `sessionSigningKey` must be at least 32 characters, or the server doesn't start. If yours is shorter, generate a new one with `openssl rand -base64 32`. Changing it only signs everyone out. A `secretKey` shorter than 32 characters keeps working, with a warning, because changing it would make every account unusable.
- **Pending requests:** approve or cancel them. Requests that are still pending during the upgrade can't be approved afterwards, so they must be sent again.
- **Backups:** [back up the database](/docs/backups/). The server migrates it when it starts, and backups made with v2 can still be restored with v3.

## Upgrade steps

1. Upgrade the server. If you run [multiple replicas](/docs/multiple-replicas/#upgrading), stop all of them, then start them on v3.
2. Upgrade `revaulter-cli` (including the `ssh-agent` command), `revaulter-edit`, and apps that use the [Go library](/advanced/go-library/).
3. Each user signs in to the web UI once. On that sign-in, the browser publishes the user's new request encryption key.  
   Until then, requests for the user fail with an error asking them to sign in to Revaulter.
4. Optionally, check the web client with [`revaulter-cli check`](/advanced/web-client-integrity/), using the v3 CLI.

## What stays the same

- Passkeys, passwords, request keys, trusted OIDC issuers, and allowed IPs.
- Data encrypted with v2 can be decrypted with v3, and `revaulter-edit` files created with v2 keep working.
- Published signing keys keep their key IDs.
- Anchors pinned by clients stay valid, so you don't need to pin or confirm them again. The first time a v3 client connects, it records the user's new request key.

## Changes you may need to act on

### CLI

- Until an anchor is pinned for a server, commands need `--user-id`, shown in the web UI under **Settings → User**. Servers you already pinned work without it. See [Pinned users](/cli/revaulter-cli/#pinned-users).
- `encrypt` no longer requires `--algorithm`, and defaults to `XC20P` (XChaCha20-Poly1305). `A256GCM` and `C20P` still work, and the output always records the algorithm to decrypt with.
- `ssh-agent` only signs SSH logins and git signatures for its key, its `--note` is limited to 66 characters, and it refuses to start if its default socket directory isn't private.
- `check` also verifies the root page and the security headers, so a v3 CLI reports differences when it checks a v2 server.

### `revaulter-edit`

- `edit` and `write` fail when `--key-label` (or `REVAULTER_KEY_LABEL`) or `--server` differs from the file's. To move a file to another key label or server, use `write --rotate-key`. See [Changing a file's key](/cli/revaulter-edit/#changing-a-files-key).
- New files use `XC20P` unless `--algorithm` says otherwise.

### REST API and Go library

If you wrote your own client:

- Request and response envelopes use MLKEM1024-P384, with `requestEncAlg` and `transportAlg` set to `mlkem1024p384+a256gcm`, and `GET /v2/request/pubkey` returns a version 3 bundle. See the [REST API reference](/advanced/rest-api-reference/).
- When Revaulter terminates TLS directly (`tlsPath`, `tlsCertPEM`, or `tlsKeyPEM`), it now requires TLS 1.3 with a hybrid post-quantum key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, or `SecP384r1MLKEM1024`). See [Post-Quantum Cryptography](/docs/post-quantum/).
- Publishing a signing key requires a `possessionSignature` made with the key.
- Changing sensitive settings (such as adding or removing passkeys and trusted issuers, or updating firewall rules) requires a [passkey confirmation](/advanced/rest-api-reference/#passkey-confirmation).
- In the Go library, `EncryptRequest.Algorithm` is optional and defaults to `XC20P`, and decrypting requires the nonce and the tag.

---
title: "REST API Reference"
weight: 41
---

This page describes all Revaulter REST API endpoints.

For most use cases, the [Revaulter CLI](/cli/revaulter-cli/) or the [Go library](/advanced/go-library/) handle the protocol for you. Use the REST API directly only when building custom integrations.

All request and response bodies use `application/json` unless noted otherwise. Base64-encoded fields accept both standard and URL-safe base64 (with or without padding).

---

## Utility endpoints

### `GET /healthz`

Health check endpoint.

**Response:** `204 No Content`

---

### `GET /info`

Returns information about the server.

**Response:** `200 OK`

```json
{
  "product": "revaulter",
  "apiVersion": 2,
  "version": "2.9.0",
  "commit": "abc1234",
  "buildDate": "2026-11-01T12:00:00Z",
  "hasIntegrity": true,
  "signupAllowed": false
}
```

`hasIntegrity` is `true` when the build includes a signed manifest of the web client. See [Verifying the web client's integrity](/advanced/web-client-integrity/).

`signupAllowed` is `true` when new accounts can be created.

---

### `GET /info/integrity`

Returns the signed manifest of the web client's files and its cosign bundle, which `revaulter-cli check` verifies.

**Response:** `200 OK`

```json
{
  "manifest": "<manifest text>",
  "bundle": { "...cosign bundle..." }
}
```

Returns `404 Not Found` for builds without a signed manifest.

---

## Request endpoints (`/v2/request`)

These endpoints are used by the CLI (or custom clients) to submit cryptographic requests and poll for results. They do not require a session. Instead, requests carry a credential in the `Authorization` header. Each user chooses in the web UI which kinds of credentials are accepted, and can enable both at once:

- **Request key** (enabled by default): the per-user static request key, sent as `Authorization: RequestKey <requestKey>`. Note: request keys carry an `rvk_` prefix.
- **OIDC token**: a short-lived JWT signed by one of the user's trusted OIDC issuers (e.g. GitHub Actions OIDC token), sent as `Authorization: Bearer <jwt>`. These requests must also include the `X-Revaulter-User: <userId>` header, because the token on its own doesn't identify a Revaulter user. See [Authenticating with OIDC tokens](/docs/oidc-authentication/).

To retrieve the result of a request, clients can also use the request's **result token**, sent as `Authorization: ResultToken <resultToken>`. See `GET /v2/request/result/:state` below.

A missing credential, or a request key or OIDC token that isn't valid, returns `401 Unauthorized`.

> For backwards compatibility, the server also accepts a request key with the `Bearer` scheme (`Authorization: Bearer <requestKey>`), or without any scheme (`Authorization: <requestKey>`). New clients should use the `RequestKey` scheme. JWTs are only recognized with the `Bearer` scheme.

The `X-Revaulter-User` header is optional with request keys and result tokens.

### `POST /v2/request/encrypt`

### `POST /v2/request/decrypt`

### `POST /v2/request/sign`

Submit an encrypt, decrypt, or sign request for approval. The credential in the `Authorization` header (and, for OIDC tokens, the `X-Revaulter-User` header) identifies the user who will approve the request.

The request payload is encrypted end-to-end by the CLI before submission. The server stores the encrypted envelope without being able to read it.

**Request body:**

```json
{
  "keyLabel": "boot-disk",
  "algorithm": "A256GCM",
  "timeout": "5m",
  "note": "boot unlock",
  "requestEncAlg": "mlkem1024p384+a256gcm",
  "kemCiphertext": "<base64url>",
  "encryptedPayloadNonce": "<base64url>",
  "encryptedPayload": "<base64url>"
}
```

| Field | Required | Description |
| --- | --- | --- |
| `keyLabel` | Yes | Logical key label for key derivation: 1-24 characters, letters, digits, and `_ . + -` (case-insensitive) |
| `algorithm` | Yes | Algorithm identifier (max 64 chars). Encrypt and decrypt accept `XC20P` (alias `xchacha20-poly1305`), `A256GCM` (alias `aes-256-gcm`), and `C20P` (alias `chacha20-poly1305`). Sign accepts `ES256`, `ES384`, `ES512`, `Ed25519`, `Ed25519ph`, `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` |
| `timeout` | No | Request timeout as seconds or Go duration (default: server `requestTimeout`, max: 24h) |
| `note` | No | Note displayed in the web UI: up to 80 letters, digits, spaces, and `. / _ -` |
| `requestEncAlg` | Yes | Must be `mlkem1024p384+a256gcm` |
| `kemCiphertext` | Yes | MLKEM1024-P384 ciphertext encapsulated to the user's request public key: 1665 bytes (base64url) |
| `encryptedPayloadNonce` | Yes | AES-GCM nonce for the encrypted payload: 12 bytes (base64url) |
| `encryptedPayload` | Yes | The encrypted request payload, followed by the 16-byte AES-GCM tag (base64url) |

The AES-256-GCM key is HKDF-SHA256 of the MLKEM1024-P384 shared secret, with an empty salt and `info` set to `revaulter/v2/request-enc`. Servers before v3 used other fields and `ecdh-p256+mlkem768+a256gcm`, which are rejected with `unsupported requestEncAlg`.

The AES-256-GCM additional data is the following string, with lines separated by `\n` and no trailing newline:

```text
algorithm=<algorithm>
keyLabel=<keyLabel>
operation=<operation>
v=1
```

`operation` is `encrypt`, `decrypt`, or `sign`. `keyLabel` must be lowercase, and signing algorithms must be `ES256`, `ES384`, `ES512`, `Ed25519`, `Ed25519ph`, `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`, matching the canonical values the server stores and the browser uses to build the additional data. Encryption algorithms are stored as sent.

Returns `409 Conflict` if the user has not published a request encryption key yet (for example, an account created before v3 that has not signed in since upgrading).

**Response:** `202 Accepted`

```json
{
  "state": "<uuid>",
  "pending": true,
  "resultToken": "rvr_<random>"
}
```

`resultToken` authenticates `GET /v2/request/result/:state` for this request only. Unlike the request credential, it stays valid until the request is completed or expires, so clients can keep polling after a short-lived OIDC token has expired. Servers that predate result tokens omit this field.

### Inner payload

The `encryptedPayload` field carries a JSON object encrypted end-to-end to the user's public key, so the server can't read it. The browser decrypts it when it shows the request, and validates it after the user approves.

The shape varies per operation. All `value`/`nonce`/`tag`/`additionalData` fields are base64url-encoded.

```json
{
  "value": "<base64url>",
  "nonce": "<base64url>",
  "tag": "<base64url>",
  "additionalData": "<base64url>",
  "clientTransportKey": "<base64url>",
  "verificationCode": "K7F3QX"
}
```

`clientTransportKey` is required on every operation: it is an ephemeral MLKEM1024-P384 public key (1665 bytes, unpadded base64url) generated per request, which the browser uses to encrypt the response. The web UI rejects requests with an invalid key.

`verificationCode` is a random 6-character code (`0-9` and `A-Z`, case-insensitive, with `0` and `O` treated as equivalent) generated for each request. The web UI displays it as 3 emojis or as text so the user can confirm that the request matches what their client sent. Requests without a code can still be approved with a warning, while requests with an invalid code cannot be approved.

**Encrypt-specific behavior:**

- `algorithm` must be one of the AEAD primitives accepted by the server: `XC20P`, `A256GCM`, or `C20P` (or an alias)
- `value` carries the plaintext bytes to encrypt (base64url) - `additionalData` is optional
- `nonce` and `tag` must be empty
- The approved response envelope carries the ciphertext, nonce, and tag. See `GET /v2/request/result/:state` below

**Decrypt-specific behavior:**

- `algorithm` must be one of the AEAD primitives accepted by the server: `XC20P`, `A256GCM`, or `C20P` (or an alias). It must match what was used at encryption time
- `value`, `nonce`, and `tag` carry the ciphertext, nonce, and authentication tag respectively (base64url) - `additionalData` must match what was used at encryption time
- The approved response envelope carries the recovered plaintext

**Sign-specific behavior:**

- `algorithm` must be one of the signing algorithms listed above
- `value` carries the bytes to sign (base64url), which depend on the algorithm:
  - `ES256`: the 32-byte SHA-256 digest of the message
  - `ES384`: the 48-byte SHA-384 digest of the message
  - `ES512`: the 64-byte SHA-512 digest of the message
  - `Ed25519`: the message itself, up to 100 KB
  - `Ed25519ph`: the 64-byte SHA-512 digest of the message
  - ML-DSA: the 64-byte μ from FIPS 204, `SHAKE256(SHAKE256(publicKey, 64) || 0x00 || 0x00 || message, 64)`, which gives a pure ML-DSA signature of the message, with an empty context. Get the public key from `GET /v2/request/signing-pubkey` (returns `404` until the user creates the key in the web UI)
- `nonce`, `tag`, and `additionalData` must be empty
- ECDSA (RFC 6979, low-S) and EdDSA (`Ed25519` and `Ed25519ph`, RFC 8032) signatures are deterministic, whereas ML-DSA signatures are randomized (hedged): signing the same input twice with ML-DSA produces different valid signatures
- The approved response carries a detached signature. See `GET /v2/request/result/:state` below

---

### `GET /v2/request/pubkey`

Get the user's public encryption key, along with the hybrid anchor public keys and the signatures over them. The CLI uses the encryption key to encrypt request payloads end-to-end, pins the anchor keys (TOFU), and verifies both signatures, to detect a server that substitutes its own key.

**Response:** `200 OK`

```json
{
  "userId": "<uuid>",
  "requestEncAlg": "mlkem1024p384+a256gcm",
  "requestEncPubkey": "<base64url>",
  "anchorEs384PublicKey": "<canonical JWK body>",
  "anchorMldsa87PublicKey": "<base64url>",
  "pubkeyBundleVersion": 3,
  "pubkeyBundleSignatureEs384": "<base64url>",
  "pubkeyBundleSignatureMldsa87": "<base64url>"
}
```

`requestEncPubkey` is the user's MLKEM1024-P384 (ML-KEM-1024 + P-384) public key, 1665 bytes, and `requestEncAlg` is `mlkem1024p384+a256gcm`. The signatures cover the payload of version `3`, the only version clients accept. Servers before v3 returned version `1` or `2`, with P-256 and ML-KEM-768 keys.

Returns `409 Conflict` if the user doesn't have a request encryption key: either the signup isn't complete, or the account was created before v3 and the user hasn't signed in to the web UI since the upgrade.

---

### `GET /v2/request/signing-pubkey`

Get the public key of one of the user's signing keys, with its publication proof when the key is published.

**Query parameters:**

| Parameter | Required | Description |
| --- | --- | --- |
| `label` | Yes | Key label |
| `algorithm` | No | `ES256` (default), `ES384`, `ES512`, `Ed25519`, `Ed25519ph`, `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`, case-insensitive |

**Response:** `200 OK`

```json
{
  "id": "<key-id>",
  "algorithm": "ES256",
  "keyLabel": "release-signing",
  "jwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" },
  "publicationPayload": "<canonical body>",
  "publicationSignatureEs384": "<base64url>",
  "publicationSignatureMldsa87": "<base64url>"
}
```

The `publication*` fields are omitted when the key has no publication proof. Clients should verify the proof against the user's pinned anchor before trusting the key.

Returns `404 Not Found` if the user has no signing key with that label and algorithm.

---

### `GET /v2/request/result/:state`

Long-poll for the result of a previously submitted request. The server holds the connection until the request is completed, canceled, or expires, or until the client disconnects. If another client starts polling the same request, the server answers the earlier one with the pending response.

A final result can be retrieved only once: after that, the server returns `404 Not Found`.

This endpoint accepts the `resultToken` returned when the request was created, in the `Authorization: ResultToken <resultToken>` header. It also accepts the same credentials as the other request endpoints.

**Pending response:** `202 Accepted`

```json
{
  "state": "<uuid>",
  "pending": true
}
```

**Completed response:** `200 OK`

```json
{
  "state": "<uuid>",
  "done": true,
  "responseEnvelope": {
    "transportAlg": "mlkem1024p384+a256gcm",
    "kemCiphertext": "<base64url>",
    "nonce": "<base64url>",
    "ciphertext": "<base64url>",
    "resultType": "bytes"
  }
}
```

`kemCiphertext` is encapsulated to the `clientTransportKey` of the request (1665 bytes), `nonce` is 12 bytes, and `ciphertext` ends with the 16-byte tag. The AES-256-GCM key is HKDF-SHA256 of the MLKEM1024-P384 shared secret, with an empty salt and `info` set to `revaulter/v2/transport/<state>`.

The AES-256-GCM additional data is the following string, with the same `operation` and `algorithm` as the request's additional data, lines separated by `\n`, and no trailing newline:

```text
algorithm=<algorithm>
operation=<operation>
state=<state>
v=1
```

After AES-GCM decryption of the envelope, the plaintext JSON for a `sign` operation has the following shape:

```json
{
  "state": "<uuid>",
  "operation": "sign",
  "algorithm": "ES256",
  "keyLabel": "release-signing",
  "signature": "<base64url>",
  "signingKeyId": "<key-id>"
}
```

- `signature` is the detached signature: 64, 96, or 132 bytes in raw `r || s` form (*not* ASN.1 DER) for `ES256`, `ES384`, or `ES512`, 64 bytes for `Ed25519` and `Ed25519ph`, and the FIPS 204 encoding for ML-DSA
- `algorithm` and `keyLabel` echo the request, so the client can check that they match before accepting the signature
- `signingKeyId` is the ID of the key that produced the signature (its RFC 7638 JWK thumbprint)
- Clients that need DER-encoded signatures (e.g., for OpenSSL) must convert them themselves. The CLI can produce a compact JWS with `--format jws` (see the [CLI docs](/cli/revaulter-cli/))

**Declined/expired response:** `409 Conflict`

```json
{
  "state": "<uuid>",
  "failed": true,
  "reason": "expired",
  "error": "Request expired before it was approved"
}
```

`reason` is `canceled` when the user declined the request, or `expired` when it expired before the user approved it.

---

## API endpoints (`/v2/api`)

These endpoints are used by the web UI to list, view, and approve or cancel requests, and to manage signing keys. All endpoints require an authenticated session (session cookie or bearer token).

### `GET /v2/api/list`

List pending requests for the authenticated user.

**Response:** `200 OK`

```json
[
  {
    "state": "<uuid>",
    "status": "pending",
    "operation": "encrypt",
    "userId": "<uuid>",
    "keyLabel": "boot-disk",
    "algorithm": "A256GCM",
    "requestor": "192.168.1.100",
    "requestorAuth": "requestKey",
    "date": 1713200000,
    "expiry": 1713200300,
    "note": "boot unlock"
  }
]
```

`requestorAuth` is how the client authenticated: `requestKey` or `oidc`. For `oidc`, the response also includes `oidcIssuer` and `oidcSubject`, from the client's token.

**Streaming mode:** Set the `Accept` header to `application/x-ndjson` to receive an NDJSON stream. The server sends the initial list, followed by updates as requests arrive, are approved, or expire.

---

### `GET /v2/api/request/:state`

Get full details of a specific request, including the encrypted request envelope.

**Response:** `200 OK`

```json
{
  "state": "<uuid>",
  "status": "pending",
  "operation": "encrypt",
  "userId": "<uuid>",
  "keyLabel": "boot-disk",
  "algorithm": "A256GCM",
  "requestor": "192.168.1.100",
  "requestorAuth": "requestKey",
  "date": 1713200000,
  "expiry": 1713200300,
  "note": "boot unlock",
  "encryptedRequest": {
    "kemCiphertext": "<base64url>",
    "nonce": "<base64url>",
    "ciphertext": "<base64url>"
  }
}
```

Returns `403 Forbidden` if the request is not assigned to the authenticated user.

---

### `POST /v2/api/confirm`

Approve or cancel a pending request.

**Approve request body:**

```json
{
  "state": "<uuid>",
  "confirm": true,
  "responseEnvelope": {
    "transportAlg": "mlkem1024p384+a256gcm",
    "kemCiphertext": "<base64url>",
    "nonce": "<base64url>",
    "ciphertext": "<base64url>",
    "resultType": "bytes"
  }
}
```

The server rejects a response envelope whose `kemCiphertext` isn't 1665 bytes, whose `nonce` isn't 12 bytes, or whose `ciphertext` is shorter than the 16-byte tag.

**Approve response:** `200 OK`

```json
{
  "confirmed": true
}
```

**Cancel request body:**

```json
{
  "state": "<uuid>",
  "cancel": true
}
```

**Cancel response:** `200 OK`

```json
{
  "canceled": true
}
```

Exactly one of `confirm` or `cancel` must be `true`. When confirming, `responseEnvelope` is required and validated. Returns `409 Conflict` if the request is no longer in a pending state.

---

## Auth endpoints (`/v2/auth`)

Authentication and user management endpoints. Registration, login, device login, and the pairing endpoints called by the new device (`/v2/auth/pairing/hello` and `/v2/auth/pairing/device-status`) are public. All other endpoints require an authenticated session.

Web sessions use a cookie. Native apps receive a session token from device login and send it as `Authorization: Bearer <sessionToken>`.

### Registration

#### `POST /v2/auth/register/begin`

Start a new account registration.

Returns `403 Forbidden` when `disableSignup` is `true` or when it's unset and an account already exists (`register/finish` and `finalize-signup` return the same error, so a registration that started before the first account was created can't be completed).

`displayName` is at most 100 bytes long and can't contain line breaks or other non-printable characters.

**Request body:**

```json
{
  "displayName": "Alice"
}
```

**Response:** `200 OK`

```json
{
  "challengeId": "<uuid>",
  "challenge": "<base64url>",
  "expiresAt": 1713200300,
  "mode": "webauthn",
  "options": { "...WebAuthn creation options..." },
  "basePrfSalt": "<base64url>"
}
```

#### `POST /v2/auth/register/finish`

Complete account registration with the WebAuthn credential response.

**Request body:**

```json
{
  "challengeId": "<uuid>",
  "credential": { "...WebAuthn credential response..." }
}
```

**Response:** `200 OK`

```json
{
  "registered": true,
  "session": {
    "userId": "<uuid>",
    "displayName": "Alice",
    "requestKey": "",
    "requestKeyEnabled": true,
    "requestOidcEnabled": false,
    "requestOidcIssuers": [],
    "anchorFingerprint": "",
    "wrappedKeyEpoch": 1,
    "credentialWrappedKeyEpoch": 1,
    "pubkeyBundleVersion": 0,
    "allowedIps": [],
    "ttl": 300
  }
}
```

The account isn't ready until [`POST /v2/auth/finalize-signup`](#post-v2authfinalize-signup) stores its keys, so `requestKey` and `anchorFingerprint` are empty, and `pubkeyBundleVersion` is `0`.

### Login

#### `POST /v2/auth/login/begin`

Start a WebAuthn login flow (discoverable credential).

**Request body:** None required.

**Response:** `200 OK`

```json
{
  "challengeId": "<uuid>",
  "challenge": "<base64url>",
  "expiresAt": 1713200300,
  "mode": "webauthn",
  "options": { "...WebAuthn assertion options..." },
  "basePrfSalt": "<base64url>"
}
```

#### `POST /v2/auth/login/finish`

Complete login with the WebAuthn assertion response.

**Request body:**

```json
{
  "challengeId": "<uuid>",
  "credential": { "...WebAuthn assertion response..." }
}
```

**Response:** `200 OK`

```json
{
  "authenticated": true,
  "session": {
    "userId": "<uuid>",
    "displayName": "Alice",
    "requestKey": "rvk_AbCdEf0123456789GhIj",
    "requestKeyEnabled": true,
    "requestOidcEnabled": false,
    "requestOidcIssuers": [],
    "anchorFingerprint": "<fingerprint>",
    "wrappedKeyEpoch": 1,
    "credentialWrappedKeyEpoch": 1,
    "pubkeyBundleVersion": 3,
    "allowedIps": [],
    "ttl": 300
  },
  "wrappedPrimaryKey": "<base64url>",
  "wrappedAnchorKey": "<base64url>",
  "credentialWrappedKeyEpoch": 1,
  "wrappedKeyStale": false
}
```

When `wrappedKeyStale` is `true`, the password was changed while signed in with a different passkey, so this passkey's wrapped key still uses the old password. See [Cryptography architecture](/docs/crypto-architecture/).

### Device login

Native apps sign in with a device credential added via [pairing](#device-pairing), signing a server challenge with both their ES384 (P-384) and ML-DSA-87 keys. See [Cryptography architecture](/docs/crypto-architecture/#device-credentials).

Device sessions also use those keys instead of a passkey to confirm sensitive actions (see [Passkey confirmation](#passkey-confirmation)).

#### `POST /v2/auth/device/login/begin`

Start a device login. Returns a 60-second challenge even if the user or device does not exist.

**Request body:**

```json
{
  "userId": "<uuid>",
  "credentialId": "<base64url, 16 bytes>"
}
```

**Response:** `200 OK`

```json
{
  "challengeId": "<uuid>",
  "challenge": "<base64url, 32 bytes>",
  "expiresAt": 1713200060
}
```

#### `POST /v2/auth/device/login/finish`

Complete a device login.

**Request body:**

```json
{
  "challengeId": "<uuid>",
  "credentialId": "<base64url>",
  "signatureEs384": "<base64url, 96 bytes>",
  "signatureMldsa87": "<base64url, 4627 bytes>"
}
```

**Response:** `200 OK`

```json
{
  "authenticated": true,
  "sessionToken": "<token>",
  "sessionExpiresAt": 1713200300,
  "userId": "<uuid>",
  "wrappedPrimaryKey": "<base64url>",
  "wrappedAnchorKey": "<base64url>",
  "credentialWrappedKeyEpoch": 1,
  "wrappedKeyStale": false
}
```

Call `GET /v2/auth/session` with `sessionToken` to fetch session details. Returns `401 Unauthorized` if the credential or signatures are invalid, `409 Conflict` if the challenge expired or was already used, and `429 Too Many Requests` under the same per-user rate limit as passkey logins.

### Session management

#### `GET /v2/auth/session`

Get the current session information. Requires an authenticated session.

**Response:** `200 OK`

```json
{
  "authenticated": true,
  "userId": "<uuid>",
  "displayName": "Alice",
  "requestKey": "rvk_AbCdEf0123456789GhIj",
  "requestKeyEnabled": true,
  "requestOidcEnabled": true,
  "requestOidcIssuers": [
    {
      "id": "<uuid>",
      "displayName": "Release workflow",
      "issuer": "https://token.actions.githubusercontent.com",
      "audience": "https://revaulter.example.com",
      "subject": "repo:my-org/my-app:ref:refs/tags/*",
      "createdAt": 1713200000
    }
  ],
  "anchorFingerprint": "<fingerprint>",
  "wrappedKeyEpoch": 1,
  "credentialWrappedKeyEpoch": 1,
  "pubkeyBundleVersion": 3,
  "allowedIps": [],
  "ttl": 280
}
```

`wrappedKeyEpoch` advances on every password change. `credentialWrappedKeyEpoch` is the epoch of the passkey used for this session, which is older if that passkey missed the last password change. Passkeys added in the session must be signed with `credentialWrappedKeyEpoch`: see [`POST /v2/auth/credentials/add/finish`](#post-v2authcredentialsaddfinish).

`pubkeyBundleVersion` is `0` for accounts created before v3 that haven't published a request encryption key yet. The web UI publishes it with [`POST /v2/auth/pubkey-bundle`](#post-v2authpubkey-bundle).

`anchorFingerprint` is computed by the server from the anchor public keys it stores. Clients shouldn't show it to users as the fingerprint to compare: the web UI computes its own from the anchor it unwraps with the passkey.

#### `GET /v2/auth/pubkey-bundle`

Get the public key bundle that [`GET /v2/request/pubkey`](#get-v2requestpubkey) returns to clients, authenticating with the session instead of a request credential. Requires an authenticated session.

The web UI calls it after every unlock to check that the keys the server stores match the keys derived from the passkey.

**Response:** `200 OK`, with the same body as `GET /v2/request/pubkey`.

#### `POST /v2/auth/pubkey-bundle`

Store the request public key and the pubkey bundle of an account created before v3. The web UI calls it the first time the user signs in after the upgrade, when the session's `pubkeyBundleVersion` is `0`. Requires an authenticated session.

The server verifies both signatures with the anchor public keys stored at signup, and stores the key once only, so it can't replace a key that's already set.

**Request body:**

```json
{
  "requestEncAlg": "mlkem1024p384+a256gcm",
  "requestEncPubkey": "<base64url>",
  "pubkeyBundleSignatureEs384": "<base64url>",
  "pubkeyBundleSignatureMldsa87": "<base64url>",
  "pubkeyBundleVersion": 3
}
```

`requestEncAlg` must be `mlkem1024p384+a256gcm`, and `requestEncPubkey` must be base64url without padding, since the signatures cover the exact strings.

**Response:** `200 OK`

```json
{
  "ok": true
}
```

Sending the key that's already stored succeeds again, as long as the bundle verifies. A different key gets `409 Conflict`, and a bundle that doesn't verify gets `400 Bad Request`.

#### `POST /v2/auth/logout`

End the current session.

**Response:** `200 OK`

```json
{
  "loggedOut": true
}
```

### Passkey confirmation

Some actions need more than a session: you must confirm them with one of your passkeys, which must verify you (with a PIN or biometric). These are:

| Action | Endpoint |
| --- | --- |
| `allowed-ips` | `POST /v2/auth/allowed-ips` |
| `regenerate-request-key` | `POST /v2/auth/regenerate-request-key` |
| `request-auth-methods` | `POST /v2/auth/request-auth-methods` |
| `add-request-oidc-issuer` | `POST /v2/auth/request-oidc-issuers/add` |
| `delete-request-oidc-issuer` | `POST /v2/auth/request-oidc-issuers/delete` |
| `update-wrapped-key` | `POST /v2/auth/update-wrapped-key` |
| `delete-credential` | `POST /v2/auth/credentials/delete` |

To confirm an action, get a challenge with `POST /v2/auth/reauth/begin`, run a WebAuthn assertion with the returned options, and send the result in the `reauth` field of the action's request body:

```json
{
  "reauth": {
    "challengeId": "<uuid>",
    "credential": { "...WebAuthn assertion response..." }
  }
}
```

Each confirmation is for one action and can be used once. Starting a new one cancels the previous one.

In a device session, `POST /v2/auth/reauth/begin` omits `options`, and the device signs the confirmation with both of its signing keys instead. The signed message is `revaulter/v2/device-reauth\n` followed by these lines, separated by `\n`:

```text
action=<action>
challenge=<challenge>
credentialId=<the device's credentialId>
userId=<user ID>
v=1
```

The ES384 signature is raw `r || s` over SHA-384 of the message, and the ML-DSA-87 signature uses an empty context. Send both in the `reauth` field:

```json
{
  "reauth": {
    "challengeId": "<uuid>",
    "signatureEs384": "<base64url, 96 bytes>",
    "signatureMldsa87": "<base64url, 4627 bytes>"
  }
}
```

Device challenges expire after 60 seconds and are bound to the session's device.

Requests without a valid confirmation are rejected, and recorded in the [audit log](/advanced/audit-events/) with `outcome=denied`:

- `403 Forbidden` when the confirmation is missing or fails verification
- `400 Bad Request` when the confirmation was started for a different action
- `409 Conflict` when the confirmation expired or was already used

#### `POST /v2/auth/reauth/begin`

Start a confirmation for an action.

**Request body:**

```json
{
  "action": "delete-credential"
}
```

**Response:** `200 OK`

```json
{
  "challengeId": "<uuid>",
  "challenge": "<base64url>",
  "expiresAt": 1713200300,
  "options": { "...WebAuthn request options..." }
}
```

For `update-wrapped-key`, `options` only allow the passkey you signed in with. `options` is omitted for device sessions.

### Signup finalization

#### `POST /v2/auth/finalize-signup`

Upload the user's wrapped keys, public encryption key, and anchor public keys after registration. The browser calls this after creating the keys and wrapping them with the WebAuthn PRF output.

**Request body:**

```json
{
  "requestEncAlg": "mlkem1024p384+a256gcm",
  "requestEncPubkey": "<base64url>",
  "wrappedPrimaryKey": "<base64url>",
  "anchorEs384PublicKey": "<canonical JWK body>",
  "anchorMldsa87PublicKey": "<base64url>",
  "pubkeyBundleSignatureEs384": "<base64url>",
  "pubkeyBundleSignatureMldsa87": "<base64url>",
  "pubkeyBundleVersion": 3,
  "wrappedAnchorKey": "<base64url>",
  "attestationPayload": "<canonical body>",
  "attestationSignatureEs384": "<base64url>",
  "attestationSignatureMldsa87": "<base64url>"
}
```

`requestEncPubkey` is the MLKEM1024-P384 public key derived from the primary key, encoded as base64url without padding, and `requestEncAlg` must be `mlkem1024p384+a256gcm`. `pubkeyBundleVersion` must be `3`: web clients before v3 signed bundles that covered other keys, which the server rejects.

**Response:** `200 OK`

```json
{
  "ok": true,
  "session": {
    "userId": "<uuid>",
    "displayName": "Alice",
    "requestKey": "rvk_AbCdEf0123456789GhIj",
    "requestKeyEnabled": true,
    "requestOidcEnabled": false,
    "requestOidcIssuers": [],
    "anchorFingerprint": "<fingerprint>",
    "wrappedKeyEpoch": 1,
    "credentialWrappedKeyEpoch": 1,
    "pubkeyBundleVersion": 3,
    "allowedIps": [],
    "ttl": 300
  }
}
```

### User settings

#### `POST /v2/auth/allowed-ips`

Set the list of IP addresses and ranges allowed to submit requests for this user. Requests from other addresses are rejected. An empty list allows all addresses. The list can have at most 32 entries, after removing duplicates (a longer one fails with `400 Bad Request`). Requires a [passkey confirmation](#passkey-confirmation).

**Request body:**

```json
{
  "allowedIps": ["192.168.1.0/24", "10.0.0.5"],
  "reauth": { "...passkey confirmation..." }
}
```

**Response:** `200 OK`

```json
{
  "ok": true,
  "allowedIps": ["192.168.1.0/24", "10.0.0.5"]
}
```

#### `POST /v2/auth/regenerate-request-key`

Generate a new per-user request key. The old key stops working immediately. Requires a [passkey confirmation](#passkey-confirmation).

**Request body:**

```json
{
  "reauth": { "...passkey confirmation..." }
}
```

**Response:** `200 OK`

```json
{
  "ok": true,
  "requestKey": "rvk_NewRequestKey1234567"
}
```

#### `POST /v2/auth/request-auth-methods`

Enable or disable the credentials the CLI can use to authenticate requests for this user: the static request key and JWTs from the user's trusted OIDC issuers. Requires a [passkey confirmation](#passkey-confirmation).

**Request body:**

```json
{
  "requestKeyEnabled": false,
  "requestOidcEnabled": true,
  "reauth": { "...passkey confirmation..." }
}
```

**Response:** `200 OK`

```json
{
  "ok": true,
  "requestKeyEnabled": false,
  "requestOidcEnabled": true
}
```

#### `POST /v2/auth/request-oidc-issuers/add`

Add a trusted OIDC issuer. Each user can have up to 25. Requires a [passkey confirmation](#passkey-confirmation).

**Request body:**

```json
{
  "displayName": "Release workflow",
  "issuer": "https://token.actions.githubusercontent.com",
  "audience": "https://revaulter.example.com",
  "subject": "repo:my-org/my-app:ref:refs/tags/*",
  "jwksUrl": "",
  "reauth": { "...passkey confirmation..." }
}
```

| Field | Required | Description |
| --- | --- | --- |
| `displayName` | No | Name shown in the web UI (max 100 chars) |
| `issuer` | Yes | Value of the token's `iss` claim, matched exactly (max 512 chars) |
| `audience` | Yes | Value that must appear in the token's `aud` claim (max 512 chars) |
| `subject` | Yes | Pattern the token's `sub` claim must match, where `*` matches any sequence of characters (max 512 chars). It can't consist only of wildcards |
| `jwksUrl` | No | HTTPS URL of the issuer's JWKS. When empty, it's resolved with OpenID Connect discovery, which requires `issuer` to be an HTTPS URL |

**Response:** `200 OK`, with the updated list

```json
{
  "ok": true,
  "requestOidcIssuers": [
    {
      "id": "<uuid>",
      "displayName": "Release workflow",
      "issuer": "https://token.actions.githubusercontent.com",
      "audience": "https://revaulter.example.com",
      "subject": "repo:my-org/my-app:ref:refs/tags/*",
      "createdAt": 1713200000
    }
  ]
}
```

Returns `400 Bad Request` when a field is invalid, and `409 Conflict` when the user already has the maximum number of issuers.

#### `POST /v2/auth/request-oidc-issuers/delete`

Remove a trusted OIDC issuer. Requires a [passkey confirmation](#passkey-confirmation).

**Request body:**

```json
{
  "id": "<uuid>",
  "reauth": { "...passkey confirmation..." }
}
```

**Response:** `200 OK`, with the updated list

```json
{
  "ok": true,
  "requestOidcIssuers": []
}
```

Returns `404 Not Found` if the issuer doesn't exist.

#### `POST /v2/auth/update-display-name`

Update the user's display name. The same limits apply as at registration.

**Request body:**

```json
{
  "displayName": "Alice Smith"
}
```

**Response:** `200 OK`

```json
{
  "ok": true,
  "displayName": "Alice Smith"
}
```

#### `POST /v2/auth/update-wrapped-key`

Update the wrapped primary key and wrapped anchor key of the passkey or device you signed in with, for example after setting, changing, or removing the password. Requires a [confirmation](#passkey-confirmation) with that same passkey or device.

**Request body:**

```json
{
  "credentialId": "<base64url>",
  "wrappedPrimaryKey": "<base64url>",
  "wrappedAnchorKey": "<base64url>",
  "advanceEpoch": true,
  "signatureEs384": "<base64url>",
  "signatureMldsa87": "<base64url>",
  "reauth": { "...passkey confirmation..." }
}
```

- `credentialId` must be the passkey or device you signed in with
- `wrappedPrimaryKey` and `wrappedAnchorKey` are both required, and must be valid envelopes. For a device, `wrappedPrimaryKey` must be a device envelope
- `signatureEs384` and `signatureMldsa87` are the user's anchor signatures over the message `revaulter/v2/wrapped-key-update\n` followed by these lines, separated by `\n`:

  ```text
  userId=<user ID>
  credentialId=<credentialId>
  wrappedPrimaryKeyHash=<base64url SHA-256 of wrappedPrimaryKey>
  wrappedAnchorKeyHash=<base64url SHA-256 of wrappedAnchorKey>
  challenge=<challenge of the confirmation>
  v=1
  ```

- Set `advanceEpoch` to `true` when the password changes, so the user's other passkeys are marked as stale
- `expectedWrappedKeyEpoch` is optional: when set, the request fails with `409 Conflict` if the user's `wrappedKeyEpoch` changed since the client read it

To re-wrap other paired devices in the same request (for example on a password change), include a `devices` array with up to 100 entries:

```json
{
  "devices": [
    {
      "credentialId": "<device credentialId>",
      "wrappedPrimaryKey": "<base64url>",
      "wrappedAnchorKey": "<base64url>",
      "signatureEs384": "<base64url>",
      "signatureMldsa87": "<base64url>"
    }
  ]
}
```

Each entry uses the same signature format and confirmation challenge, with that device's `credentialId` and wrapper hashes. Each `wrappedPrimaryKey` must be a device envelope whose `passwordRequired` matches the top-level `wrappedPrimaryKey`. All credentials in the request are updated atomically.

Optional optimistic concurrency fields:

- `expectedWrappedKeyEpoch`: rejected with `409 Conflict` if the user's `wrappedKeyEpoch` changed before the transaction commits
- `expectedDeviceCredentialIds`: array of all device `credentialId` values observed when building the request, rejected with `409 Conflict` if a device finished pairing or was removed in the meantime

**Response:** `200 OK`

```json
{
  "ok": true,
  "wrappedKeyEpoch": 2
}
```

Returns `409 Conflict` while a passkey is being added, while a device is being paired, or when `expectedWrappedKeyEpoch` or `expectedDeviceCredentialIds` no longer matches the account.

### Credential management

#### `GET /v2/auth/credentials`

List all passkeys and devices for the authenticated user.

**Response:** `200 OK`

```json
[
  {
    "id": "<uuid>",
    "credentialId": "<base64url>",
    "type": "passkey",
    "displayName": "YubiKey 5",
    "wrappedKeyEpoch": 1,
    "wrappedKeyStale": false,
    "createdAt": 1713100000,
    "lastUsedAt": 1713200000
  },
  {
    "id": "<uuid>",
    "credentialId": "<base64url>",
    "type": "device",
    "displayName": "Alice's iPhone",
    "wrappedKeyEpoch": 1,
    "wrappedKeyStale": false,
    "createdAt": 1713150000,
    "lastUsedAt": 1713200000,
    "publicKeys": {
      "signEs384": "<base64url>",
      "kaP384": "<base64url>",
      "signMldsa87": "<base64url>",
      "kemMlkem1024": "<base64url>"
    },
    "attestationPayload": "<canonical body>",
    "attestationSignatureEs384": "<base64url>",
    "attestationSignatureMldsa87": "<base64url>"
  }
]
```

Rename and delete take `id`, while `update-wrapped-key` takes `credentialId`. Clients must verify a device's anchor attestation before wrapping keys for it.

#### `POST /v2/auth/credentials/add/begin`

Start adding a new WebAuthn credential to the account.

**Request body:**

```json
{
  "credentialName": "Backup YubiKey"
}
```

**Response:** `200 OK`

```json
{
  "challengeId": "<uuid>",
  "challenge": "<base64url>",
  "expiresAt": 1713200300,
  "options": { "...WebAuthn creation options..." },
  "basePrfSalt": "<base64url>"
}
```

#### `POST /v2/auth/credentials/add/finish`

Complete adding a new credential.

**Request body:**

```json
{
  "challengeId": "<uuid>",
  "credential": { "...WebAuthn credential response..." },
  "credentialName": "Backup YubiKey",
  "wrappedPrimaryKey": "<base64url>",
  "wrappedAnchorKey": "<base64url>",
  "attestationPayload": "<canonical body>",
  "attestationSignatureEs384": "<base64url>",
  "attestationSignatureMldsa87": "<base64url>"
}
```

The attestation, signed by the user's anchor key, proves that the user approved the new passkey.

The new passkey's keys are wrapped with the current session passkey's password, so the attestation's `wrappedKeyEpoch` must match the session's `credentialWrappedKeyEpoch`. If the session passkey missed a password change, the new passkey inherits that older epoch and is also marked stale. Sessions without a recorded passkey receive `403 Forbidden` and must sign in again.

**Response:** `200 OK`

```json
{
  "ok": true
}
```

#### `POST /v2/auth/credentials/rename`

Rename a credential.

**Request body:**

```json
{
  "id": "<base64url>",
  "displayName": "Main YubiKey"
}
```

**Response:** `200 OK`

```json
{
  "ok": true
}
```

#### `POST /v2/auth/credentials/delete`

Delete a credential. The account must keep at least one passkey. Requires a [passkey confirmation](#passkey-confirmation).

**Request body:**

```json
{
  "id": "<id from GET /v2/auth/credentials>",
  "reauth": { "...passkey confirmation..." }
}
```

**Response:** `200 OK`

```json
{
  "ok": true
}
```

Returns `409 Conflict` if deleting the credential would leave no passkey on the account.

### Device pairing

Pairing registers a native app's device credential from an already signed-in client:

1. The signed-in client starts a session and displays a pairing payload (QR code, link, or text)
2. The new device submits its public keys in a `hello` message
3. The signed-in client verifies the `hello` and sends a random `nonce`
4. Both clients derive and display a 6-digit verification code. Once the user confirms they match, the signed-in client wraps the account keys and completes the session

See [Cryptography architecture](/docs/crypto-architecture/#pairing) for the cryptographic details.

Each user can have one active pairing session at a time, valid for 5 minutes. Password changes are blocked while a session is open. The new device is unauthenticated during pairing and identifies the session by `userId` and `sessionId`.

Session `status` progresses through `created`, `hello`, `nonce`, and `completed` (or `canceled` / `expired`). Status endpoints support long-polling via `knownStatus`: when set, the server holds the request until `status` changes, the session expires, or the connection closes. Each side can have one long-poll per session: a newer one ends the older one with `409 Conflict`.

#### `POST /v2/auth/pairing/create`

Start a pairing session, replacing any existing session for the user.

**Request body:**

```json
{
  "server": "https://revaulter.example.com"
}
```

`server` is the server URL included in the pairing payload (`https://`, or `http://` for loopback addresses).

**Response:** `200 OK`

```json
{
  "sessionId": "<base64url, 16 bytes>",
  "expiresAt": 1713200300
}
```

Returns `409 Conflict` while a passkey registration is in progress.

#### `POST /v2/auth/pairing/hello`

Submit the new device's public keys, signatures, and MAC (up to 32 KiB). Public endpoint called by the new device.

**Request body:**

```json
{
  "userId": "<uuid>",
  "sessionId": "<base64url>",
  "hello": {
    "deviceName": "Alice's iPhone",
    "credentialId": "<base64url, 16 bytes>",
    "publicKeys": {
      "signEs384": "<base64url>",
      "kaP384": "<base64url>",
      "signMldsa87": "<base64url>",
      "kemMlkem1024": "<base64url>"
    },
    "signatureEs384": "<base64url>",
    "signatureMldsa87": "<base64url>",
    "mac": "<base64url>"
  }
}
```

The server verifies both signatures, and the signed-in client verifies `mac`.

**Response:** `200 OK`

```json
{
  "ok": true
}
```

Returns `404 Not Found` if the session doesn't exist, or `409 Conflict` if a hello was already submitted or the session is no longer open.

#### `GET /v2/auth/pairing/:id`

Get the session status and, once received, the device's hello. Pass `?knownStatus=<status>` (for example `?knownStatus=created`) to long-poll until the status changes.

When the status is `completed`, the response includes `completedRecordId`, which is the server record ID of the paired credential. The credential ID is in `hello.credentialId`.

**Response:** `200 OK`

```json
{
  "sessionId": "<base64url>",
  "status": "hello",
  "expiresAt": 1713200300,
  "hello": { "...as sent to /v2/auth/pairing/hello..." }
}
```

#### `POST /v2/auth/pairing/nonce`

Submit the pairing nonce after verifying the device's hello.

While the session is open, resubmitting the same nonce and MAC returns success. A different nonce or MAC returns `409 Conflict`.

**Request body:**

```json
{
  "sessionId": "<base64url>",
  "nonce": "<base64url, 32 bytes>",
  "nonceMac": "<base64url, 32 bytes>"
}
```

**Response:** `200 OK`

```json
{
  "ok": true
}
```

#### `POST /v2/auth/pairing/device-status`

Get the session status and, once set, the nonce. Public endpoint called by the new device. Omit `knownStatus` to return immediately.

**Request body:**

```json
{
  "userId": "<uuid>",
  "sessionId": "<base64url>",
  "knownStatus": "hello"
}
```

**Response:** `200 OK`

```json
{
  "status": "nonce",
  "expiresAt": 1713200300,
  "nonce": "<base64url>",
  "nonceMac": "<base64url>"
}
```

#### `POST /v2/auth/pairing/complete`

Register the paired device after the user confirms the verification codes match.

**Request body:**

```json
{
  "sessionId": "<base64url>",
  "displayName": "Alice's iPhone",
  "wrappedPrimaryKey": "<base64url>",
  "wrappedAnchorKey": "<base64url>",
  "attestationPayload": "<canonical body>",
  "attestationSignatureEs384": "<base64url>",
  "attestationSignatureMldsa87": "<base64url>"
}
```

`displayName` is optional and defaults to `deviceName` from the hello. The anchor attestation must cover this device's keys, use a `createdAt` timestamp within 2 minutes, and carry the session's `credentialWrappedKeyEpoch`.

**Response:** `200 OK`

```json
{
  "id": "<uuid>",
  "credentialId": "<base64url>"
}
```

Returns `409 Conflict` if the session is not in the `nonce` state.

#### `POST /v2/auth/pairing/cancel`

Cancel the pairing session.

**Request body:**

```json
{
  "sessionId": "<base64url>"
}
```

**Response:** `200 OK`

```json
{
  "ok": true
}
```

---

## Signing key publication

Third-party verifiers can fetch signing public keys by a stable key ID. The ID is the RFC 7638 JWK thumbprint of the public key, base64url-encoded: `base64url(SHA-256(canonical-JWK))`, where the canonical JWK is the JSON object with its members in lexicographic order: `{"crv":"P-256","kty":"EC","x":"…","y":"…"}` for `ES256` keys (with `P-384` for `ES384` and `P-521` for `ES512`), `{"crv":"Ed25519","kty":"OKP","x":"…"}` for `Ed25519` and `Ed25519ph` keys, and `{"alg":"ML-DSA-65","kty":"AKP","pub":"…"}` for ML-DSA keys, with the key's algorithm in `alg`.

The server stores each key in both JWK and PEM (PKIX) form, with a `published` flag. Only published keys are served by the public endpoints below. Unpublished keys, including the ones stored automatically after a sign operation, are hidden from public lookups.

Publishing a key requires a publication proof: a payload describing the key, signed by the user's anchor keys (ES384 and ML-DSA-87), and by the signing key itself to show that the user holds its private key. The web UI creates it when you publish a key. Verifiers can check the proof against the user's anchor, so a compromised server can't publish a key of its own.

Each user can have one key per `(algorithm, keyLabel)` pair. Creating a key under a label and algorithm that already have one is rejected with `409 Conflict`: delete the existing key first. Other users can store the same public key in their own accounts, but only the user who holds its private key can publish it.

To revoke a key, unpublish it (reversible) or delete it (permanent). Consumers should treat a `404` for a known key ID as revocation.

### Authenticated endpoints

#### `GET /v2/api/signing-keys`

List the authenticated user's signing keys. The list doesn't include the JWK and PEM: fetch them by ID with the endpoint below.

**Response:** `200 OK`

```json
[
  {
    "id": "<key-id>",
    "algorithm": "ES256",
    "keyLabel": "release-signing",
    "published": true,
    "hasProof": true,
    "possessionVerified": true,
    "createdAt": "2026-04-17T12:00:00Z",
    "updatedAt": "2026-04-17T12:00:00Z"
  }
]
```

#### `GET /v2/api/signing-keys/:id`

Return a single signing key owned by the current user, including the stored JWK and PEM, and the publication proof if there is one.

**Response:** `200 OK`

```json
{
  "id": "<key-id>",
  "algorithm": "ES256",
  "keyLabel": "release-signing",
  "published": false,
  "hasProof": false,
  "possessionVerified": false,
  "createdAt": "2026-04-17T12:00:00Z",
  "updatedAt": "2026-04-17T12:00:00Z",
  "jwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" },
  "pem": "-----BEGIN PUBLIC KEY-----\n…\n-----END PUBLIC KEY-----\n"
}
```

Returns `404 Not Found` when the ID doesn't match a key belonging to the authenticated user, so a guessed ID can't probe another user's keys.

#### `POST /v2/api/signing-keys`

Create a new signing key for the current user. The `published` flag in the request body controls whether the key is served by the public endpoints below. The server checks that:

- `algorithm` is `ES256`, `ES384`, `ES512`, `Ed25519`, `Ed25519ph`, `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`
- `keyLabel` is 1-24 characters long and contains only letters, digits, and `_ . + -`. It's stored in lowercase
- `jwk` is a valid public JWK for the algorithm: an EC P-256, P-384, or P-521 key for `ES256`, `ES384`, or `ES512`, an OKP Ed25519 key for `Ed25519` and `Ed25519ph`, or an AKP key with the same `alg` for ML-DSA. JWKs with private key material (`d` or `priv`), or with an invalid key, are rejected
- `pem` holds a single `PUBLIC KEY` block with a valid PKIX `SubjectPublicKeyInfo`
- The JWK and PEM describe the same public key (otherwise, the response is `400 Bad Request`)
- When `published` is `true`, the publication proof is present and valid

**Request body:**

```json
{
  "algorithm": "ES256",
  "keyLabel": "release-signing",
  "jwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" },
  "pem": "-----BEGIN PUBLIC KEY-----\n…\n-----END PUBLIC KEY-----\n",
  "published": true,
  "publicationPayload": "<canonical body>",
  "publicationSignatureEs384": "<base64url>",
  "publicationSignatureMldsa87": "<base64url>",
  "possessionSignature": "<base64url>"
}
```

The publication proof fields are required when `published` is `true`, and optional otherwise. They must be sent together:

- `publicationPayload` is the canonical body, `publicationSignatureEs384` and `publicationSignatureMldsa87` are the anchor signatures over `revaulter/v2/signing-key-publication\n` followed by the body
- `possessionSignature` is a signature by the key being published over `revaulter/v2/signing-key-possession\n` followed by the same body. `ES256`, `ES384`, and `ES512` keys sign its SHA-256, SHA-384, or SHA-512 digest (raw `r||s`), `Ed25519` and ML-DSA keys sign the message, and `Ed25519ph` keys sign its SHA-512 digest. It's checked when the proof is stored, and isn't stored or served

**Response:** `201 Created`

```json
{
  "id": "<key-id>",
  "algorithm": "ES256",
  "keyLabel": "release-signing",
  "published": true,
  "hasProof": true,
  "possessionVerified": true,
  "createdAt": "2026-04-17T12:00:00Z",
  "updatedAt": "2026-04-17T12:00:00Z"
}
```

This endpoint never overwrites a key: if the user already has a key with the same algorithm and label, created earlier or stored automatically after a sign operation, the request is rejected with `409 Conflict`. The same happens if the user already stored the same key under another label, or if `published` is `true` and another user already published the key. To store a different key under the same label, delete the existing one first. To publish or unpublish an existing key, use `POST /v2/api/signing-keys/:id`.

#### `POST /v2/api/signing-keys/:id`

Publish or unpublish a signing key owned by the current user. For example, use it to unpublish a key, or to publish a key that was stored automatically after a sign operation.

**Request body:**

```json
{ "published": false }
```

To publish a key whose `possessionVerified` is `false` (including keys without a proof or unpublished keys migrated from earlier releases), include `publicationPayload`, `publicationSignatureEs384`, `publicationSignatureMldsa87`, and `possessionSignature`, as for `POST /v2/api/signing-keys`. Publishing returns `409 Conflict` if another user already published the key.

**Response:** `200 OK`

```json
{
  "id": "<key-id>",
  "algorithm": "ES256",
  "keyLabel": "release-signing",
  "published": false,
  "hasProof": true,
  "possessionVerified": true,
  "createdAt": "2026-04-17T12:00:00Z",
  "updatedAt": "2026-04-17T12:00:00Z"
}
```

Returns `404 Not Found` when the ID doesn't match a key belonging to the authenticated user, so a guessed ID can't probe another user's keys.

#### `DELETE /v2/api/signing-keys/:id`

Permanently delete a signing key owned by the current user. Its ID stops resolving, and you can create a new key with the same algorithm and label.

**Response:** `200 OK`

```json
{ "deleted": true }
```

Returns `404 Not Found` when the ID doesn't match a key belonging to the authenticated user, so a guessed ID can't probe another user's keys. Deleting the same ID again also returns `404`.

### Public (unauthenticated) endpoints

These endpoints take only the key ID. There's no endpoint to list keys, so clients must get the key ID some other way.

Both endpoints are rate-limited and return `Cache-Control: public, max-age=600`. Unknown IDs return `404 Not Found`.

#### `GET /v2/signing-keys/:id.jwk`

**Alias: `GET /v2/signing-keys/:id.json`**

Returns the stored JWK, with the key's metadata, its publication proof, and the user's anchor public keys.

**Response:** `200 OK`

```json
{
  "id": "<key-id>",
  "algorithm": "ES256",
  "keyLabel": "release-signing",
  "createdAt": "2026-04-17T12:00:00Z",
  "jwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" },
  "publicationPayload": "<canonical body>",
  "publicationSignatureEs384": "<base64url>",
  "publicationSignatureMldsa87": "<base64url>",
  "anchorEs384PublicKey": "<canonical JWK body>",
  "anchorMldsa87PublicKey": "<base64url>"
}
```

#### `GET /v2/signing-keys/:id.pem`

**Alias: `GET /v2/signing-keys/:id.pub`**

Returns the stored PEM with `Content-Type: application/x-pem-file`. This is the form consumed by OpenSSL and many standard verifier libraries.

### Verification

An external verifier receives a message, a detached signature, and the signer's published key ID or PEM. To verify an `ES256`, `ES384`, or `ES512` signature (raw `r || s`):

1. Import the PEM (or JWK) public key
2. Convert the raw `r || s` signature to the format your library expects (ASN.1 DER for OpenSSL, while WebCrypto's `verify` API accepts the raw form)
3. Verify the signature over the message with ECDSA and the algorithm's curve and hash: P-256 and SHA-256 for `ES256`, P-384 and SHA-384 for `ES384`, or P-521 and SHA-512 for `ES512`

For the other algorithms:

- `Ed25519`: verify over the message with any standard Ed25519 library
- `Ed25519ph`: verify with Ed25519ph (RFC 8032), over the message's SHA-512 digest
- ML-DSA: verify over the message with pure ML-DSA and an empty context, using any FIPS 204 library, such as Go's `crypto/mldsa` or OpenSSL 3.5 and newer

> ML-DSA signatures are randomized: signing the same input twice produces two different valid signatures. Even for deterministic algorithms, verify signatures with the public key rather than comparing signature bytes.

## Rate-limiting

Requests over a rate limit get `429 Too Many Requests`, with a `Retry-After` header in seconds:

- `/v2/request/*` and the public signing key endpoints are limited per client IP address
- Registration, login, device login, and `/v2/auth/pairing/hello` are limited per client IP address
- `/v2/auth/pairing/device-status` has a separate per-IP limit to accommodate long-polling
- The other `/v2/auth/*` and `/v2/api/*` endpoints, which need a session, are limited per user

IPv6 clients are counted by their /64 prefix.

---
title: "Cryptography Architecture"
weight: 31
---

This document describes the cryptography Revaulter v3 uses in the browser client, the CLI protocol, and the server's storage model.
It focuses on how WebAuthn PRF, WebCrypto, optional passwords, the primary key, and request and response envelopes fit together.

Revaulter is designed so the server relays and stores encrypted material, while the browser performs the sensitive cryptographic operations.
The server never derives the user's primary key, never performs the requested encryption or decryption itself, and never sees plaintext payloads.

> The strings that domain-separate signatures and key derivations start with `revaulter/v2/` even in Revaulter v3.  
> Revaulter v3 improves the v2 protocol (you could call it "v2.5") rather than replacing it: the design is the same, with some algorithms changed, such as MLKEM1024-P384 for request and response envelopes.

## High-level model

Revaulter has three key layers:

1. `prfSecret`: a 32-byte secret returned by the authenticator through the WebAuthn PRF extension during login
2. `primaryKey`: a random 32-byte root key generated in the browser and stored on the server only in wrapped form
3. Derived keys: deterministic keys derived from the `primaryKey` for request decryption, application encryption and decryption, and signing

Each account also has a random [anchor key pair](#anchor-key), which is wrapped alongside the `primaryKey` and signs the account's public keys.

```mermaid
flowchart TD
    A[WebAuthn PRF output<br/>prfSecret] --> B[HKDF wrapping key derivation]
    P[Optional password] --> C[Argon2id stretch]
    C --> B
    B --> D[AES-256-GCM unwrap]
    S[Wrapped primary key<br/>stored on server] --> D
    D --> E[Primary key<br/>32 random bytes]
    E --> F[Static request decryption key<br/>MLKEM1024-P384: ML-KEM-1024 and P-384]
    E --> G[Per-operation encryption keys]
    E --> I[Signing keys<br/>ES256, ES384, ES512, Ed25519, Ed25519ph, ML-DSA]
    E --> H[Other credential wrappers<br/>same root key, different wrapping blobs]
    W[Wrapped anchor key<br/>stored on server] --> DA[AES-256-GCM unwrap]
    B --> DA
    DA --> K[Anchor key pair<br/>ES384 and ML-DSA-87]
```

## Browser-side crypto and WebCrypto usage

The browser uses WebCrypto for:

- Generating the random 256-bit `primaryKey`
- HKDF-SHA-256 derivation for wrapping keys, request and transport encryption keys, operation keys, and signing keys
- AES-256-GCM wrap and unwrap of the `primaryKey` and the anchor key
- AES-256-GCM for request and response envelopes, and for application encrypt and decrypt operations
- ECDSA P-384 (ES384) key generation and signing for the anchor key

Outside WebCrypto, the browser uses:

- WebAuthn with the PRF extension to get `prfSecret`
- [`@awasm/noble`](https://github.com/paulmillr/awasm-noble) for Argon2id (password stretching), and XChaCha20-Poly1305 and ChaCha20-Poly1305 (application encrypt/decrypt operations)
- [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) for MLKEM1024-P384 (ML-KEM-1024 with P-384) in the request and response encryption, ML-DSA-87 for the anchor key, and ML-DSA signing keys
- [`@noble/curves`](https://github.com/paulmillr/noble-curves) for signing with ES256, ES384, ES512, Ed25519, and Ed25519ph

Why the split:

- WebCrypto covers AES-GCM, HKDF, and ES384 with the browser's native implementation
- WebCrypto doesn't offer XChaCha20-Poly1305, ChaCha20-Poly1305, Argon2id, MLKEM1024-P384, or ML-DSA, so those come from `@awasm/noble` and `@noble/post-quantum`
- WebCrypto always hashes its input before signing, so ECDSA signing uses `@noble/curves` to sign the SHA-256, SHA-384, or SHA-512 digest as is, which matches standard ES256, ES384, and ES512 verification

## WebCrypto security notes

Because the cryptography runs in the browser, Revaulter's security depends partly on the integrity of the browser environment.

Constraints:

- WebCrypto must run in a secure context, which in practice means `https://` or `http://localhost`
- The app sets a Content Security Policy to reduce the risk of script injection around the crypto code. If you run your own proxy in front of Revaulter, make sure it preserves the CSP headers

Even with these mitigations, some risk remains, because the code that handles secrets runs in a general-purpose client runtime:

- A malicious script running in the page could read plaintext inputs, the in-memory `primaryKey`, or operation results before they're re-encrypted. To limit this, the primary key is kept only in memory, never in local storage, session storage, or cookies
- Browser extensions, compromised dependencies, browser bugs, or a compromised device can weaken the security of in-browser cryptography
- Revaulter reduces server-side exposure, but you still have to trust the browser and the device it runs on

## Primary key lifecycle

The `primaryKey` is the root secret for a user account.
It is generated once in the browser during setup and reused across passkeys by re-wrapping it for each credential.

Properties:

- Size: 32 bytes
- Generation: random, in the browser, through WebCrypto
- Storage: only as a wrapped blob on the server
- Exposure: held in browser memory after a successful sign-in or password unlock

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Authenticator
    participant S as Server

    B->>A: WebAuthn assertion with PRF
    A-->>B: prfSecret
    Note over B: Generate random primaryKey
    Note over B: Derive wrappingKey from prfSecret and optional password
    Note over B: Wrap primaryKey with AES-256-GCM
    B->>S: Store wrappedPrimaryKey and static public keys
    Note over S: Server stores only wrapped form
```

## Wrapping key derivation

The wrapping key is what encrypts and authenticates the `primaryKey` and the anchor key for storage.
It is derived from two factors:

- Required factor: `prfSecret` from WebAuthn PRF
- Optional factor: user password

### Without a password

The wrapping key is derived directly from the PRF output with HKDF-SHA-256:

```text
wrappingKey = HKDF-SHA-256(
  IKM  = prfSecret
  salt = empty
  info = "revaulter/v2/primaryKeyWrap\nuserId={userId}\nv=1"
  len  = 32 bytes
)
```

### With a password

The password is first stretched with Argon2id, and the result becomes the HKDF salt:

```text
stretched = Argon2id(
  password,
  salt = 16 random bytes,
  m = 128 MiB,
  t = 4,
  p = 1,
  hashLen = 32
)

wrappingKey = HKDF-SHA-256(
  IKM  = prfSecret,
  salt = stretched,
  info = "revaulter/v2/primaryKeyWrap\nuserId={userId}\nv=1",
  len  = 32 bytes
)
```

Why this construction:

- The PRF output is a high-entropy secret that only the authenticator can produce
- The password adds a second factor without becoming the direct encryption key
- Argon2id makes offline password guessing expensive for an attacker who obtains both a wrapped key blob and its PRF secret, for example by compromising the passkey
- Including the `userId` in the HKDF `info` keeps wrapping keys for different accounts independent

## Wrapped primary key format

The primary key is wrapped with AES-256-GCM.

Parameters:

- Key: 32-byte `wrappingKey`
- Nonce: random 12 bytes
- Plaintext: 32-byte `primaryKey`
- AAD: `revaulter/v2/wrapped-primary-key\nuserId={userId}\nv=1`

The stored blob is a base64url-encoded JSON envelope.
When there's a password:

```json
{
  "v": 1,
  "passwordRequired": true,
  "argon2id": {
    "m": 131072,
    "t": 4,
    "p": 1,
    "salt": "<base64url>"
  },
  "nonce": "<base64url>",
  "ciphertext": "<base64url>"
}
```

Without a password:

```json
{
  "v": 1,
  "passwordRequired": false,
  "nonce": "<base64url>",
  "ciphertext": "<base64url>"
}
```

At sign-in, a successful AES-GCM unwrap is both the passkey check and the password check.

## Deriving keys from the primary key

After unwrapping the `primaryKey`, the browser derives every other account-level key from it with HKDF-SHA-256.
Each derivation uses an empty HKDF salt and a purpose-specific `info` string.

### Request decryption key pair

The browser derives a stable MLKEM1024-P384 (`draft-ietf-hpke-pq`, `draft-irtf-cfrg-hybrid-kems`) key pair from the `primaryKey`. MLKEM1024-P384 combines ML-KEM-1024 and P-384, so an attacker has to break both to read a request.

Process:

1. HKDF derives 256 bits with `info = revaulter/v2/requestEncKey\nalg=MLKEM1024-P384\nuserId={userId}\nv=1`
2. That 32-byte value is the MLKEM1024-P384 private key seed: SHAKE256 expands it into the ML-KEM-1024 and P-384 keys
3. The public key is stored on the server in the [public key bundle](#anchor-key), signed by the anchor, at signup

This static public key lets the CLI encrypt request payloads end-to-end to the browser without the server being able to decrypt them.

> Accounts created before v3 had separate P-256 and ML-KEM-768 request keys. The first time the user signs in after upgrading, the browser derives the MLKEM1024-P384 key, signs a new public key bundle with the anchor, and stores it.  
> The server accepts it only if it's signed by the anchor stored at signup, and only once. Until then, clients created in v2 can't send requests to the user.

### Operation keys

For each encrypt or decrypt request, the browser derives a 256-bit operation key from the `primaryKey` with:

```text
info = "algorithm={algorithm}\nkeyLabel={keyLabel}\nuserId={userId}\nv=1"
```

Each combination of label and algorithm gets its own deterministic operation key from the same root key.

The browser and the server both accept JOSE-style (`XC20P`, `A256GCM`, `C20P`) and long-form (`xchacha20-poly1305`, `aes-256-gcm`, `chacha20-poly1305`) algorithm names, case-insensitively.

Before the algorithm name goes into the HKDF `info`, it's converted to its long form (`xchacha20-poly1305`, `aes-256-gcm`, or `chacha20-poly1305`).
So encrypt and decrypt can use different accepted spellings and still derive the same operation key.
The AAD strings (transport AAD and request-encryption AAD) still use the name exactly as given, so the CLI and the browser must use the same spelling within a single request.

AES-256-GCM comes from WebCrypto, while XChaCha20-Poly1305 and ChaCha20-Poly1305 are provided by `@awasm/noble`.

Every encryption uses a random nonce, and the operation key for a label never changes:

- `XC20P` (XChaCha20-Poly1305) uses a 24-byte nonce, which is large enough that a label can encrypt any number of messages. It's the default for `revaulter-cli encrypt`, the Go library, and new `revaulter-edit` files.
- `A256GCM` and `C20P` use a random 12-byte nonce. If using those, make sure to not encrypt more than about 2^32 (~4 billion) messages with the same label and algorithm.

### Signing keys

For the `sign` operation, the browser derives a deterministic signing key from the `primaryKey`.
Revaulter supports ES256 (ECDSA P-256), ES384 (ECDSA P-384), ES512 (ECDSA P-521), Ed25519, Ed25519ph, ML-DSA-44, ML-DSA-65, and ML-DSA-87.

All algorithms use the same HKDF `info` format, which includes the algorithm, so each algorithm gets a different key for the same label:

```text
info = "revaulter/v2/signingKey\nalgorithm={algorithm}\nkeyLabel={keyLabel}\nuserId={userId}\nv=1"
```

For ES256, ES384, and ES512:

1. HKDF derives 1.5 times the byte length of the curve's scalar: 48 bytes (384 bits) for P-256, 72 bytes (576 bits) for P-384, and 99 bytes (792 bits) for P-521
2. The output is reduced to a scalar in `[1, n - 1]` as `(seed mod (n - 1)) + 1` (FIPS 186-5 Appendix A.2.1 extra-random-bits modular reduction)
3. `@noble/curves` signs the SHA-256, SHA-384, or SHA-512 digest with that scalar, with no additional hashing
4. Signatures are deterministic (RFC 6979) and use the low-S form

For Ed25519 and Ed25519ph:

1. HKDF derives 256 bits, which become the Ed25519 private key seed
2. Ed25519 signs the message itself
3. Ed25519ph signs the 64-byte SHA-512 digest of the message, as defined in RFC 8032, without hashing it again

For ML-DSA (FIPS 204):

1. HKDF derives 256 bits, which become the key generation seed
2. The web app or the native app signs the 64-byte message representative μ (see [Request encryption path](#request-encryption-path)) using hedged (randomized) pure ML-DSA with an empty context, producing a standard signature over the message
3. The requester fetches the public key from the server to compute μ, so the key must be created in the web app or the native app before signing

This `info` string differs from `revaulter/v2/requestEncKey` and the operation-key format, so signing keys are independent of every other kind of key.
Deriving the same scalar as another kind of key is computationally infeasible.

Key stability:

- The signing key is a pure function of `primaryKey`, `userId`, `keyLabel`, and `algorithm`
- Password changes and credential changes only re-wrap the `primaryKey`; they do not change it
- Because of that, published signing public keys stay the same across password changes and passkey changes
- The browser does not cache derived signing keys on disk: they are re-derived from the in-memory `primaryKey` as needed

```mermaid
flowchart TD
    PK[primaryKey] --> HK1[HKDF info: requestEncKey + alg + userId]
    PK --> HK3[HKDF info: algorithm + keyLabel + userId]
    PK --> HK4[HKDF info: signingKey + algorithm + keyLabel + userId]
    HK1 --> XW[Static MLKEM1024-P384 request key pair]
    HK3 --> OP[Per-operation encryption key]
    HK4 --> SIG[Deterministic signing key<br/>ES256, ES384, ES512, Ed25519, Ed25519ph, ML-DSA]
```

### Publication of signing public keys

Signing public keys can optionally be published on the server so external verifiers can fetch them by a stable key ID.

- The key ID is the RFC 7638 JWK thumbprint of the public key: the base64url-encoded SHA-256 of the canonical JSON `{"crv":"P-256","kty":"EC","x":"…","y":"…"}` for ES256 (with `P-384` for ES384 and `P-521` for ES512), `{"crv":"Ed25519","kty":"OKP","x":"…"}` for Ed25519 and Ed25519ph, or `{"alg":"…","kty":"AKP","pub":"…"}` for ML-DSA (where `alg` is `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`)
- When the web client publishes a key, it also stores a publication proof signed by the [anchor](#anchor-key), so verifiers who pinned the anchor can check that the key belongs to the account
- There's no soft delete or revocation list: verifiers should treat a 404 for a known key ID as a revocation
- That only works while the server is honest. A publication proof never expires, so a compromised server can keep serving a key, with its proof, after you unpublish or delete it. To stop trusting a key in that case, remove its key ID from the verifiers you control
- Public endpoints are unauthenticated and take only the opaque key ID; there is no listing or enumeration endpoint

## Anchor key

Each account has an anchor key pair, which acts as the account's long-lived identity.
It's a hybrid pair: an ECDSA P-384 (ES384) key and an ML-DSA-87 key.
Every anchor signature consists of one signature from each key, and both must verify.

The browser generates both keys at random during signup, so they aren't derived from the `primaryKey`.
For ML-DSA-87, the browser keeps the 32-byte seed and regenerates the key pair from it when signing.

The anchor's private keys are wrapped with the same wrapping key as the `primaryKey`, in a separate AES-256-GCM blob with AAD `revaulter/v2/wrapped-anchor\nuserId={userId}\nv=1`.
As with the `primaryKey`, each credential stores its own wrapped copy.
The server stores the anchor public keys.

The anchor signs:

- The public key bundle: the account's static request public key and algorithm, together with the anchor public keys
- An attestation for each passkey and device, covering the credential ID and a hash of the credential's public key
- Signing key publications, which tie a published signing key ID to the account
- Updates of a credential's wrapped keys, such as after a password change, covering hashes of the new wrapped blobs

Each signed message starts with a fixed prefix (`revaulter/v2/pubkey-bundle\n`, `revaulter/v2/cred-attest\n`, `revaulter/v2/signing-key-publication\n`, or `revaulter/v2/wrapped-key-update\n`), so a signature made for one purpose can't be used for another.

The server verifies each of these signatures when it receives it.  
Clients such as `revaulter-cli`, `revaulter-edit`, and the Go library pin the anchor, either from the fingerprint shown in the web UI or the first time they connect to a server.  
Before encrypting each request, they check that the public key bundle is signed by the pinned anchor, so a server can't swap in request keys of its own.  
They also record the request public key, which never changes, and refuse to proceed if the pinned anchor later signs a different one.  
Pins made by earlier releases stay valid, since the anchor doesn't change: the first time a client connects after the upgrade, it records the new request key.

The anchor fingerprint is the hex-encoded SHA-256 of the ES384 public key (as an uncompressed point) followed by the ML-DSA-87 public key.  
The web UI computes the fingerprint it shows from the anchor it unwraps with your passkey, so a server can't make it show the fingerprint of an anchor of its own.  
After every unlock, the web UI also checks that the public key bundle the server presents to clients matches the keys derived from your passkey, and disables approvals if it doesn't.

## Signup flow

Signup happens in two phases.
After the passkey is registered, the server keeps the account as a pending signup, and creates the user and credential records only when the browser has finished its local cryptographic setup and calls `finalize-signup`.

Registration doesn't evaluate the PRF, so right after registering the passkey the browser signs in with it to get `prfSecret`.

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server
    participant A as Authenticator

    B->>S: /v2/auth/register/begin
    S-->>B: challenge and creation options
    B->>A: WebAuthn registration
    A-->>B: new credential, with PRF support reported
    B->>S: /v2/auth/register/finish
    Note over S: pending signup, not in the database yet
    B->>S: /v2/auth/login/begin
    S-->>B: challenge and PRF salt
    B->>A: WebAuthn assertion with PRF
    A-->>B: assertion and prfSecret
    B->>S: /v2/auth/login/finish
    S-->>B: session for the pending signup
    Note over B: generate random primaryKey and anchor key pair
    Note over B: derive wrappingKey from prfSecret and optional password
    Note over B: wrap primaryKey and anchor key
    Note over B: derive static MLKEM1024-P384 request key pair
    Note over B: sign the public key bundle and the credential attestation with the anchor
    B->>S: /v2/auth/finalize-signup
    Note over S: verify the signatures, then create the user and credential records
```

After finalization the server stores:

- A user record with request routing metadata, the user-level `wrappedKeyEpoch`, the static request public key, the anchor public keys, and the signed public key bundle
- A credential record with that credential's `wrappedPrimaryKey`, `wrappedAnchorKey`, and attestation

## Login and unlock flow

### Passwordless account

If the wrapped envelope says `passwordRequired: false`, login is a one-step unwrap after WebAuthn:

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server
    participant A as Authenticator

    B->>S: /v2/auth/login/begin
    S-->>B: challenge and PRF salt inputs
    B->>A: WebAuthn assertion with PRF
    A-->>B: assertion and prfSecret
    B->>S: /v2/auth/login/finish
    S-->>B: session and wrappedPrimaryKey
    Note over B: HKDF(prfSecret) -> wrappingKey
    Note over B: AES-GCM unwrap -> primaryKey
```

### Password-protected account

If the wrapped envelope says `passwordRequired: true`, login becomes a WebAuthn step followed by local password unlock:

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server
    participant A as Authenticator

    B->>S: /v2/auth/login/begin
    S-->>B: challenge and PRF salt inputs
    B->>A: WebAuthn assertion with PRF
    A-->>B: assertion and prfSecret
    B->>S: /v2/auth/login/finish
    S-->>B: session, wrappedPrimaryKey, wrappedKeyEpoch metadata
    Note over B: Parse envelope and read Argon2id salt
    Note over B: Argon2id(password, salt)
    Note over B: HKDF(prfSecret, stretchedPassword) -> wrappingKey
    Note over B: AES-GCM unwrap -> primaryKey
```

Notes:

- The password is used exactly as entered, with no trimming or normalization
- A wrong password, like any other unlock failure, shows up only as an AES-GCM authentication failure during unwrap

## Changing or removing the password

Changing the password does not change the `primaryKey`.
It only changes how that same `primaryKey` is wrapped for the credential you signed in with.

Steps:

1. The browser must already have `prfSecret`, the unwrapped `primaryKey` and anchor key, and the active credential ID in memory
2. The browser derives a new wrapping key from the passkey's `prfSecret` and the new password, or no password if removing it
3. The browser wraps the same `primaryKey` and anchor key with the new wrapping key, using fresh nonces and, when applicable, a fresh Argon2id salt
4. For each paired device whose anchor attestation verifies, the browser also wraps the keys for the device's public keys with the new password; devices that don't verify keep their wrappers
5. You confirm the change with the passkey you signed in with, which must verify you (with a PIN or biometric)
6. The anchor signs, for each credential, the user ID, the credential ID, SHA-256 hashes of both new wrapped blobs, and the challenge of that passkey confirmation
7. The browser uploads the new wrapped blobs with the signatures, for the credential you signed in with and the re-wrapped devices
8. The server checks the passkey assertion and the anchor signatures, then stores the blobs and advances the user-level `wrappedKeyEpoch` in one transaction

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server

    Note over B: primaryKey and anchor key already unlocked in memory
    Note over B: derive new wrappingKey from prfSecret and the new password state
    Note over B: wrap the same primaryKey and anchor key with fresh nonces and an optional fresh Argon2id salt
    B->>S: /v2/auth/reauth/begin
    S-->>B: challenge, allowing only the current credential
    Note over B: passkey assertion with user verification
    Note over B: anchor signs the wrapper hashes and the challenge
    B->>S: /v2/auth/update-wrapped-key with the assertion and the signature, advancing the epoch
    Note over S: verify the assertion and the signature
    Note over S: store the new wrappers and advance wrappedKeyEpoch
    S-->>B: ok
```

This is a re-wrap, not a re-key:

- The account root key stays the same
- Derived operation keys stay the same
- Existing encrypted data does not need to be re-encrypted

## Multi-passkey behavior and wrapped-key epochs

Each credential stores its own wrapped copy of the same `primaryKey`.  
That is necessary because each passkey yields a different `prfSecret`, so each credential needs its own wrapper.  
The optional password also goes into each wrapper's key, so the password is effectively set per passkey.

Behavior when the password is set, changed, or removed:

- The wrapper of the credential used to make the change is updated, along with any paired devices verified against the user's anchor
- Other passkeys keep their existing wrapper (wrapping for a passkey requires its PRF secret), so they keep unlocking with their previous password, or no password
- To update another passkey, sign in with it, unlock it with its current password, and change the password again from that session
- A credential added while signed in is wrapped with the current session credential's password and inherits its epoch, so a credential added from a stale passkey is also marked stale

> ⚠️ **Warning:** Changing the password doesn't revoke the old password on other passkeys. Anyone who has one of those passkeys and knows its old password can still unlock the primary key. If a password may have leaked, change it while signed in with each passkey and delete any passkey you can't update.
>
> Changing the password also doesn't revoke older wrappers of the same passkey. Because `primaryKey` and the passkey's `prfSecret` never change, an old wrapper from a database backup or a compromised server still unlocks with that passkey and the old password. If a passkey may be compromised, delete it.

The user record stores a `wrappedKeyEpoch` that advances on every password change, and each credential records the epoch of its wrapper.  
When a credential's epoch is older than the user's, the server reports it as stale, meaning the most recent password change was made with a different credential.  
When a credential is added, its anchor-signed attestation carries the session passkey's epoch, and the server accepts only that epoch.  
It doesn't re-wrap stale credentials automatically: unlocking a stale wrapper requires its old password, so re-wrapping it at that point wouldn't apply the new one.

```mermaid
flowchart TD
    A[Password changed while signed in with credential A] --> B[User wrappedKeyEpoch increments]
    B --> C[Credential A gets a new wrapper with the new password]
    B --> D[Credential B keeps its wrapper with the old password and is reported as stale]
    D --> E[User signs in with credential B and unlocks it with the old password]
    E --> F[User changes the password again from that session]
    F --> G[Credential B gets a new wrapper with the new password]
```

This means you don't need every passkey at hand to change the password, at the cost of the old password staying valid on passkeys that haven't been updated.

## Device credentials

Native apps can't use passkeys because every Revaulter server has its own domain.

Instead, each account paired on a device gets a device credential with four device-only keys. On iOS and macOS, the ML-DSA-87 and ML-KEM-1024 keys live in the Secure Enclave, and the two P-384 keys are stored as device-only Keychain items with the same access control flags.

| Key | Algorithm | Used to |
| --- | --- | --- |
| `signEs384` | ECDSA P-384 | Sign in and confirm sensitive actions |
| `signMldsa87` | ML-DSA-87 | Sign in and confirm sensitive actions |
| `kaP384` | ECDH P-384 | Unwrap keys (classical half of MLKEM1024-P384) |
| `kemMlkem1024` | ML-KEM-1024 | Unwrap keys (post-quantum half of MLKEM1024-P384) |

Like a passkey, each device stores its own wrapped copies of the `primaryKey` and anchor key, protected by the same optional password.

Devices are added only by [pairing](#pairing). An account must always keep at least one passkey.

The anchor attestation of a device covers this hash of its public keys:

```text
credentialPublicKeyHash = base64url(SHA-256(
  "revaulter/v2/device-public-keys\n" ||
  "signEs384={signEs384}\nkaP384={kaP384}\nsignMldsa87={signMldsa87}\nkemMlkem1024={kemMlkem1024}\nv=1"
))
```

### Device wrapper

Device wrappers use the `MLKEM1024-P384` hybrid KEM (`draft-ietf-hpke-pq`, `draft-irtf-cfrg-hybrid-kems`). Wrapping uses only the device's public keys, while unwrapping requires both private keys on the device.

```text
pk           = kemMlkem1024 || kaP384
(kemCt, ss)  = MLKEM1024-P384.Encapsulate(pk)

deviceSecret = HKDF-SHA-256(
  IKM  = ss
  salt = empty
  info = "revaulter/v2/deviceUnlock\n"
       + "credentialId={credentialId}\n"
       + "userId={userId}\nv=1"
  len  = 32 bytes
)
```

`kemCt` is the ML-KEM-1024 ciphertext concatenated with the ephemeral P-384 public key (1,665 bytes). To decapsulate, the device runs ML-KEM-1024 decapsulation and P-384 ECDH (using the 48-byte x-coordinate of the shared point) and combines both secrets with the `MLKEM1024-P384` SHA3-256 combiner.

`deviceSecret` replaces `prfSecret` in [wrapping key derivation](#wrapping-key-derivation), and the stored envelope includes `kemCt`:

```json
{
  "v": 1,
  "kind": "device",
  "passwordRequired": false,
  "kemCt": "<base64url, 1665 bytes>",
  "nonce": "<base64url, 12 bytes>",
  "ciphertext": "<base64url, 48 bytes>"
}
```

- Unwrapping requires both the P-384 and ML-KEM-1024 shared secrets
- The KEM combiner binds the ciphertext and P-384 public key, and HKDF `info` binds `credentialId` and `userId`, preventing cross-credential replay
- Because wrapping uses only public keys, password changes can re-wrap all paired devices in the same `POST /v2/auth/update-wrapped-key` request
- Clients only wrap keys for device public keys verified via an anchor attestation or a pairing MAC, so the server cannot substitute its own keys

### Device login

To sign in, a device signs a single-use 32-byte server challenge (valid for 60 seconds) with both signing keys:

```text
message = "revaulter/v2/device-login\n"
        + "challenge={base64url(challenge)}\n"
        + "credentialId={credentialId}\n"
        + "userId={userId}\nv=1"
```

The ES384 signature is raw `r || s` over SHA-384 of the message, and the ML-DSA-87 signature uses an empty context. Both signatures must verify.

Device sessions confirm sensitive actions with the same two keys instead of a passkey assertion, signing a single-use 60-second server challenge bound to the action:

```text
message = "revaulter/v2/device-reauth\n"
        + "action={action}\n"
        + "challenge={base64url(challenge)}\n"
        + "credentialId={credentialId}\n"
        + "userId={userId}\nv=1"
```

The app reuses the biometric context from unlocking, avoiding a second prompt while preventing a stolen session token from authorizing sensitive actions on its own.

## Pairing

To add a new device, an already signed-in client pairs with it through the server. The signed-in client displays an out-of-band payload containing a random 32-byte `secret` that is never sent to the server:

```text
payload = "revaulter-pair:" + base64url(
  "server={server}\nuserId={userId}\nsessionId={sessionId}\nsecret={secret}\nanchorFingerprint={fingerprint}\nv=1"
)
link    = "revaulter://pair/" + base64url(...)

macKey = HKDF-SHA-256(IKM = secret, salt = empty, info = "revaulter/v2/pair/mac\nsessionId={sessionId}\nv=1", len = 32)
```

The new device pins `anchorFingerprint` from the payload instead of trusting the server on first connection.

```mermaid
sequenceDiagram
    participant E as Signed-in client
    participant S as Server
    participant D as New device

    E->>S: start pairing session
    E-->>D: payload (QR code, link, or text)
    Note over D: pin anchor, generate device keys
    D->>S: hello (public keys, signatures, MAC)
    S-->>E: hello
    Note over E: verify MAC and signatures
    E->>S: nonce, MAC, and anchor signature
    S-->>D: nonce, MAC, anchor signature, and anchor public keys
    Note over D: check anchor keys against the pinned fingerprint, verify MAC and signature
    Note over E,D: derive and compare 6-digit code
    Note over E: wrap primaryKey and anchor key, sign attestation
    E->>S: complete
    D->>S: device login
```

Both device signatures and the hello MAC cover the same transcript, binding the device's keys to the pairing session:

```text
transcript = "revaulter/v2/pair/hello\n"
           + "server={server}\nuserId={userId}\nsessionId={sessionId}\nanchorFingerprint={fingerprint}\n"
           + "credentialId={credentialId}\ndeviceName={deviceName}\n"
           + "signEs384={signEs384}\nkaP384={kaP384}\nsignMldsa87={signMldsa87}\nkemMlkem1024={kemMlkem1024}\nv=1"

helloMac = HMAC-SHA-256(macKey, transcript)
```

The server verifies the signatures, and the signed-in client verifies both the signatures and `helloMac`. The signed-in client then generates a random 32-byte nonce, and both sides derive a 6-digit verification code:

```text
nonceBody = "helloMac={base64url(helloMac)}\nnonce={base64url(nonce)}\nv=1"
nonceMac  = HMAC-SHA-256(macKey, "revaulter/v2/pair/nonce\n" || nonceBody)
code      = first 4 bytes of HMAC-SHA-256(macKey, "revaulter/v2/pair/code\n" || nonceBody), big-endian, mod 10^6
```

Choosing the nonce after receiving `helloMac` commits the device's keys first, so an attacker who captures the payload cannot grind keys to match the code.

The MAC alone doesn't stop a server that also learned the payload secret: it could answer the signed-in client with its own hello, then try nonces for the real device until its code matched. So the signed-in client also signs the nonce with the anchor:

```text
nonceSigBody = "userId={userId}\nsessionId={sessionId}\nhelloMac={base64url(helloMac)}\nnonce={base64url(nonce)}\nv=1"
nonceSig     = ES384 and ML-DSA-87 signatures over "revaulter/v2/pair/nonce-sig\n" || nonceSigBody
```

The server verifies the signatures with the user's stored anchor keys, and relays them to the new device with those keys. The device accepts the keys only if they match the fingerprint pinned from the payload, and builds `nonceSigBody` from its own hello, so it only shows a code for a nonce the signed-in client chose for that hello.

After the user confirms the codes match, the signed-in client wraps the `primaryKey` and anchor key for the device and signs its anchor attestation:

```text
"revaulter/v2/cred-attest\n"
+ "userId={userId}\ncredentialId={credentialId}\ncredentialType=device\n"
+ "credentialPublicKeyHash={credentialPublicKeyHash}\nwrappedKeyEpoch={epoch}\ncreatedAt={unix seconds}\nv=2"
```

The server verifies the attestation against the anchor and the hello before storing the device. Like a new passkey, the device is wrapped with the current credential's password and inherits its `wrappedKeyEpoch`. The server never sees `secret`, the verification code, the password, or any unwrapped key.

## Request encryption path

When the CLI submits an encrypt, decrypt, or sign request, it doesn't send the sensitive part of the request to the server in plaintext.
Instead, it encrypts it to the browser's static request keys, which are derived from the `primaryKey`.

At a high level:

1. Browser derives the static request private key from `primaryKey`
2. CLI uses the corresponding server-stored public key to build an end-to-end encrypted request payload
3. Server stores and relays that ciphertext
4. Browser decrypts the request locally when it shows it, and performs the operation after the user approves it

To encrypt a request, the CLI encapsulates a shared secret to the account's static MLKEM1024-P384 public key.  
MLKEM1024-P384 derives the shared secret from both the ML-KEM-1024 and the P-384 secrets, and binds the ephemeral P-384 ciphertext and the recipient's P-384 public key into it.  
The shared secret is expanded with HKDF-SHA-256 (`info = "revaulter/v2/request-enc"`) into an AES-256-GCM key.

The request AAD is deterministic:

```text
aad = "algorithm={algorithm}\nkeyLabel={keyLabel}\noperation={encrypt|decrypt|sign}\nv=1"
```

Decryption fails if the algorithm, key label, or operation doesn't match the ones the request was encrypted for.

For `sign`, the inner payload carries the bytes to sign, encoded as base64url:

- ES256: the 32-byte SHA-256 digest of the message
- ES384: the 48-byte SHA-384 digest of the message
- ES512: the 64-byte SHA-512 digest of the message
- Ed25519ph: the 64-byte SHA-512 digest of the message
- Ed25519: the message itself, up to the maximum request payload size
- ML-DSA: the 64-byte message representative μ = `SHAKE256(SHAKE256(publicKey, 64) || 0x00 || 0x00 || message, 64)`

For ES256, ES384, ES512, Ed25519ph, and ML-DSA, the CLI hashes the message locally, so the browser only sees the digest.
To compute μ, the CLI fetches the ML-DSA public key from the server without checking it against the anchor. Because μ includes a hash of the public key, a substituted key produces a signature that won't verify under the user's key for any message.
In every case, the server only sees the encrypted payload.

### Verification codes

The request public key isn't secret, so anyone who has it (including the server) can encrypt a forged request.
To distinguish genuine requests, the CLI generates a random verification code for each request, includes it in the encrypted payload, and prints it.
The web UI displays the same code on the request (as 3 emojis or 6 characters).

Because the server can't read the encrypted payload, a request it forges won't have the matching code.
The note, client IP, and OIDC claims all come from the server, so only the verification code confirms that a request came from your client.

## Response transport encryption path

The browser sends the result back to the CLI through a separate transport envelope.
This path uses:

- MLKEM1024-P384 (ML-KEM-1024 and P-384) key encapsulation
- Key derivation with HKDF-SHA-256
- Encryption with AES-256-GCM

The CLI generates a new MLKEM1024-P384 key pair for every request, and sends its public key inside the encrypted request payload.
The browser encapsulates a shared secret to it, and expands it with HKDF into an AES-256-GCM key.

The transport HKDF `info` is:

```text
info = "revaulter/v2/transport/{state}"
```

The transport AAD is deterministic:

```text
aad = "algorithm={algorithm}\noperation={encrypt|decrypt|sign}\nstate={state}\nv=1"
```

```mermaid
sequenceDiagram
    participant CLI
    participant S as Server
    participant B as Browser

    CLI->>S: Request with encrypted payload, which carries the transport public key
    S-->>B: Pending request notification and ciphertext
    Note over B: derive static request private key from primaryKey
    Note over B: decrypt request payload locally
    Note over B: derive operation or signing key from primaryKey
    Note over B: perform the requested encrypt, decrypt, or sign operation
    Note over B: encapsulate to the CLI's MLKEM1024-P384 transport key
    Note over B: HKDF(MLKEM1024-P384 secret) -> transport AES key
    Note over B: encrypt result with AES-256-GCM
    B->>S: transport envelope
    S-->>CLI: same envelope
    Note over CLI: decrypt envelope locally
```

Because MLKEM1024-P384 combines both shared secrets, an attacker has to break both P-384 and ML-KEM-1024 to read a request or a response.

Request and response envelopes must have a 1,665-byte MLKEM1024-P384 ciphertext, a 12-byte nonce, and a ciphertext at least as long as the 16-byte tag. The server and every client reject anything else.

## Algorithms in use

| Purpose | Algorithm |
| --- | --- |
| Secret from the authenticator | WebAuthn PRF |
| Password stretching | Argon2id (`m=128 MiB`, `t=4`, `p=1`, `hashLen=32`) |
| Key derivation | HKDF-SHA-256 |
| Wrapped primary key encryption | AES-256-GCM |
| Application encrypt/decrypt operation | XChaCha20-Poly1305 (via `@awasm/noble`), AES-256-GCM (via WebCrypto), or ChaCha20-Poly1305 (via `@awasm/noble`), named JOSE-style (`XC20P`, `A256GCM`, `C20P`) or long-form (`xchacha20-poly1305`, `aes-256-gcm`, `chacha20-poly1305`), case-insensitive |
| Application sign operation | ES256 (ECDSA P-256), ES384 (ECDSA P-384), ES512 (ECDSA P-521), Ed25519, or Ed25519ph (via `@noble/curves`); ML-DSA-44, ML-DSA-65, or ML-DSA-87 (via `@noble/post-quantum`) |
| Published signing key ID | RFC 7638 JWK thumbprint (SHA-256, base64url) |
| Anchor signatures | ES384 (ECDSA P-384, via WebCrypto) and ML-DSA-87 (via `@noble/post-quantum`), both required |
| Request key agreement | MLKEM1024-P384 (ML-KEM-1024 and ECDH P-384), via `@noble/post-quantum` in the browser |
| Request payload AEAD | AES-256-GCM |
| Response transport key agreement | MLKEM1024-P384 (ML-KEM-1024 and ECDH P-384) |
| Response transport AEAD | AES-256-GCM |
| Device key encapsulation | MLKEM1024-P384 (ML-KEM-1024 and ECDH P-384) |
| Device login and confirmation | ES384 (ECDSA P-384) and ML-DSA-87, both required |
| Pairing authentication | HMAC-SHA-256 (derived from the pairing secret via HKDF-SHA-256) |

## Security properties and consequences

- The server cannot perform user cryptographic operations because it never has the unwrapped `primaryKey`
- The server can't substitute its own request keys for an account's, because clients check that the public key bundle is signed by the anchor they pinned
- The server can create forged requests, but it can't know the requester's verification code, so approve a request only when its code matches the one shown by the requester
- A session cookie or token alone can't change who can send requests or delete credentials: replacing wrapped keys, deleting credentials, changing allowed IPs, regenerating the request key, changing request authentication methods, and adding or removing a trusted OIDC issuer all require a fresh passkey assertion with user verification (or device signatures in a device session)
- Registering a passkey and signing in require user verification (a PIN or biometric), so a stolen security key isn't enough to sign in
- A passkey change or password change normally requires only re-wrapping, not re-encrypting application data
- A successful unwrap authenticates the wrapper contents, the passkey-derived PRF input, and the optional password in one step
- Wrapping keys, static request keys, transport keys, and operation keys each use their own HKDF `info` string, so they are independent of each other
- The user ID and request metadata are part of the AAD or the HKDF `info`, so keys and ciphertexts can't be reused across contexts
- Device key unwrapping requires both the P-384 and ML-KEM-1024 shared secrets, and device authentication requires both ES384 and ML-DSA-87 signatures
- The server can't register a rogue device because clients only wrap keys for device keys authenticated by a pairing MAC or an anchor attestation

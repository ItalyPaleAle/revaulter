---
title: "Post-Quantum Cryptography"
weight: 32
---

Revaulter protects almost everything with post-quantum (PQ) cryptography by default. End-to-end encrypted requests and responses, account identity keys, paired devices, and direct TLS connections all combine a standardized PQ algorithm (ML-KEM or ML-DSA) with a classical one, so an attacker would have to break both. Symmetric encryption and password protection use 256-bit keys, which remain resistant to quantum attacks.

A few parts still rely on classical cryptography today, either because you pick the algorithm per key, or because of external dependencies. Most importantly, as of writing most passkey providers, public certificate authorities, and external identity providers have not adopted PQ signatures yet.

> For protocol details and exact parameter sets, see [Cryptography Architecture](/docs/crypto-architecture/).

## Overview

| Area | Status | What you need to do |
| --- | --- | --- |
| Encrypt and decrypt operations | Quantum-resistant (256-bit symmetric keys) | ✅ Nothing: enabled by default |
| Request and response transport | Hybrid PQ (ML-KEM-1024 + P-384, AES-256-GCM) | ✅ Nothing: enabled by default |
| Account anchor and paired devices | Hybrid PQ (ML-DSA-87 + P-384, ML-KEM-1024 + P-384) | ✅ Nothing: enabled by default |
| Direct TLS key exchange | Hybrid PQ required (TLS 1.3 with ML-KEM) | ✅ Nothing on direct TLS, but check your proxy settings if using a reverse proxy |
| Signing keys (`revaulter-cli sign`) | PQ when using `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87` | 👉 Pick an `ML-DSA` algorithm when creating the key |
| TLS certificates | Depends on your certificate authority | ⚠️ While Revaulter does accept PQ certificates, most public CAs only issue certificates with RSA or ECDSA signatures |
| Passkey sign-in | Depends on your authenticator and browser | ⚠️ Register a PQ passkey once your platform supports them |
| OIDC workload tokens | Set by your identity provider | ⚠️ While revaulter does accept JWTs signed with ML-DSA, as of writing the overwhelming majority of issuers sign tokens with RSA or ECDSA |
| Web client verification (`revaulter-cli check`) | Classical (Sigstore ECDSA) | ❌ Also pin your account anchor with `revaulter-cli trust` |

## Protected automatically

You don't need to turn anything on to protect your data against "Harvest Now, Decrypt Later" (HNDL) attacks, where an attacker captures network traffic or a database backup today hoping to decrypt it with a future quantum computer:

- Requests and responses between the CLI (or Go library) and your browser or app are encrypted end-to-end with a PQ hybrid of ML-KEM-1024 and P-384, plus AES-256-GCM.
- Encrypt and decrypt operations (`XC20P`, `A256GCM`, and `C20P`) use 256-bit symmetric keys.
- Stored account keys in the database are wrapped with 256-bit AES-GCM (plus Argon2id when you set an account password).
- Account anchors sign your public keys and credential records with both ECDSA P-384 and ML-DSA-87. Pinning your anchor (`revaulter-cli trust`) protects the CLI against a server substituting keys, even against a quantum attacker.
- Paired app devices wrap keys with ML-KEM-1024 and P-384, and sign logins and confirmations with both ECDSA P-384 and ML-DSA-87.

## Where classical cryptography still applies

### Passkeys

Revaulter uses your passkey both to sign in and (through the WebAuthn PRF extension) to unlock your wrapped keys. Both parts depend on your passkey provider until PQ passkeys become available:

- Sign-in and confirmations: WebAuthn assertions use the signature algorithm chosen when the passkey was created. Revaulter already advertises PQ passkey algorithms (`ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`) ahead of classical ones during registration, so once your browser, OS, and authenticator or password manager support PQ passkeys, newly registered passkeys will use them automatically.  
  As of writing, most platforms only support `ES256` or `Ed25519` passkeys.
- Key unlocking (PRF): Hardware security keys typically generate a separate 256-bit symmetric secret alongside the passkey, while software passkey managers choose their own internal derivation (and some may derive it from the passkey's private key). In addition, external security keys encrypt PRF traffic to the host using classical P-256 ECDH.  
  Setting an account password in Revaulter adds an independent Argon2id key to your wrapped keys, keeping database backups protected against quantum attacks regardless of how your passkey implements PRF.

### TLS connections and certificates

TLS has two separate parts: key exchange (which encrypts the connection) and the server certificate (which proves who you connected to).

- TLS key exchange: When Revaulter serves HTTPS directly (`tlsPath`, `tlsCertPEM`, or `tlsKeyPEM`), it requires TLS 1.3 with a hybrid PQ key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, or `SecP384r1MLKEM1024`). Connections that only support TLS 1.2 or classical key exchanges are rejected. Current versions of Chrome, Edge, Firefox, Safari (26 and newer), and `revaulter-cli` support this out-of-the-box.
- Behind a reverse proxy: If a reverse proxy such as Caddy, Traefik, Nginx, or Cloudflare terminates TLS in front of Revaulter, the proxy controls the TLS handshake. Most modern proxies enable `X25519MLKEM768` on TLS 1.3 by default. Set the proxy's minimum TLS version to 1.3 if you also want to block TLS 1.2 connections.
- TLS certificates: As of writing, public certificate authorities such as Let's Encrypt currently issue RSA and ECDSA certificates only, and browsers do not trust PQ CA certificates yet. Unlike key exchange, a certificate signature only has to hold during the live handshake: recording traffic today does not let a future quantum computer impersonate your server retroactively. For CLI and library calls, [anchor pinning](/cli/revaulter-cli/#trust) also verifies your account's keys with hybrid PQ signatures independent of TLS.

### Signing keys and SSH

- Signing operations (`revaulter-cli sign`): You choose the algorithm for each signing key under _Settings → Signing keys_. Pick `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87` whenever the system verifying your signatures supports PQ ML-DSA.  
  Classical algorithms (`ES256`, `ES384`, `ES512`, `Ed25519`, and `Ed25519ph`) remain available when you sign for tools that only accept classical signatures, such as Git commit verification or standard JWT verifiers.
- SSH agent (`revaulter-cli ssh-agent`): OpenSSH 10.6 and newer support hybrid `ssh-mldsa44-ed25519` user and host keys, though `revaulter-cli ssh-agent` currently supports only ECDSA (`ES256`, `ES384`, `ES512`) and `Ed25519` keys.  
  Additionally, even though this is outside of Revaulter's scope, OpenSSH 9.9 and newer use PQ key exchange to encrypt SSH sessions, so recorded SSH traffic is protected.

### External integrations

- OIDC authentication: When scripts authenticate requests with [OIDC tokens](/docs/oidc-authentication/) from GitHub Actions, GitLab CI, Kubernetes, or cloud providers, the issuer controls the key used. As of writing, these are overwhelmingly signed with classical keys (typically `RS256` or `ES256`).  
  Within Revaulter, these represent a relatively lower risk. OIDC tokens expire within minutes and only identify the caller: you still approve every request, and the request payload itself stays encrypted end-to-end with PQ cryptography.
- Web client integrity (`revaulter-cli check`): Official release manifests are signed through Sigstore's public Fulcio CA, which currently uses classical ECDSA signatures.

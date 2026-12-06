---
title: "Using Revaulter as a Go library"
weight: 44
---

Everything `revaulter-cli` does is also available as a Go package, so applications can encrypt, decrypt, sign, and verify without running the CLI.

```bash
go get github.com/italypaleale/revaulter/pkg/revaulter
```

The package documentation is on [pkg.go.dev](https://pkg.go.dev/github.com/italypaleale/revaulter/pkg/revaulter).

> Only `pkg/revaulter` is part of the public API and offers a stable API contract.

## Creating a client

A client needs the address of a Revaulter server, a per-user request key, which is shown in the web UI after registration, and the user ID shown in the web UI under **Settings → User**:

```go
client, err := revaulter.New(revaulter.Options{
    Server:     "https://revaulter.example.com",
    RequestKey: os.Getenv("REVAULTER_REQUEST_KEY"),
    UserID:     os.Getenv("REVAULTER_USER_ID"),
})
if err != nil {
    return err
}
```

If the user authenticates requests with [OIDC tokens](/docs/oidc-authentication/), pass a JWT from one of their trusted issuers as `OIDCToken` instead of `RequestKey`:

```go
client, err := revaulter.New(revaulter.Options{
    Server:    "https://revaulter.example.com",
    OIDCToken: oidcToken,
    UserID:    os.Getenv("REVAULTER_USER_ID"),
})
```

The client only uses the token to submit requests and fetch public keys: it retrieves each result with a per-request result token issued by the server, so an approval can take longer than the token's lifetime.

`OIDCToken` holds a single token. For a long-lived `Client`, set `OIDCTokenProvider` instead, which the client calls every time it needs the token. The function should cache the token until it's about to expire:

```go
client, err := revaulter.New(revaulter.Options{
    Server: "https://revaulter.example.com",
    OIDCTokenProvider: func(ctx context.Context) string {
        // Return a cached token, requesting a new one when it's about to expire
        return tokenSource.Token(ctx)
    },
    UserID: os.Getenv("REVAULTER_USER_ID"),
})
```

Clients are safe for concurrent use. Every operation blocks until the user approves the request in the browser, the operation times out, or the context is canceled:

```go
ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
defer cancel()
```

## Anchor pinning

Each user has a hybrid (ES384 + ML-DSA-87) anchor key pair that signs the public keys the server advertises. The client checks that the server presents the user's anchor, and refuses to proceed otherwise, so a compromised server can't swap in keys of its own.

The simplest way is to give the client the anchor fingerprint shown in the web UI under **Settings → User**:

```go
client, err := revaulter.New(revaulter.Options{
    Server:            "https://revaulter.example.com",
    RequestKey:        requestKey,
    AnchorFingerprint: anchorFingerprint,
})
```

With `AnchorFingerprint` set, the client checks the server's anchor against it on every connection and doesn't use a trust store, so it also works in containers and other environments without a writable home directory.

Without it, the client pins the anchor in the trust store shared with `revaulter-cli`, so an anchor pinned with `revaulter-cli trust` is already trusted by the library. Because pinning an anchor on first contact is a security decision, the library never does it on its own. Applications that can ask the user for input should implement the `ConfirmAnchor` callback:

```go
client, err := revaulter.New(revaulter.Options{
    Server:     "https://revaulter.example.com",
    RequestKey: requestKey,
    UserID:     userID,
    ConfirmAnchor: func(anchor revaulter.AnchorInfo) (bool, error) {
        fmt.Printf("First contact with %s for user %s\nFingerprint:\n%s\n", anchor.Server, anchor.UserID, anchor.FormatFingerprint(2))
        // Ask the user to compare it with the fingerprint in the web UI, and return true to pin the anchor
        return promptUser()
    },
})
```

`revaulter.AcceptAnchorOnFirstUse` pins whatever the server presents on the first connection, so it only protects later connections. If the trust store starts empty on every run, such as in an ephemeral container, use `AnchorFingerprint` instead.

## Verification codes

Every request carries a random verification code, which the web UI displays on the request card. Show it to the user so they can confirm that the request they approve matches the one your application sent:

```go
client, err := revaulter.New(revaulter.Options{
    Server:            "https://revaulter.example.com",
    RequestKey:        requestKey,
    AnchorFingerprint: anchorFingerprint,
    OnRequestSubmitted: func(req revaulter.SubmittedRequest) {
        fmt.Printf("Verification code: %s (%s)\n", req.VerificationCode.Emoji(), req.VerificationCode.Text())
    },
})
```

## Encrypting and decrypting

```go
enc, err := client.Encrypt(ctx, revaulter.EncryptRequest{
    KeyLabel:  "my-secret",
    Algorithm: revaulter.AlgorithmXC20P,
    Plaintext: []byte("hello world"),
    Note:      "backup credentials",
})
if err != nil {
    return err
}

// enc.Ciphertext, enc.Nonce, and enc.Tag are what you store
dec, err := client.Decrypt(ctx, revaulter.DecryptRequest{
    KeyLabel:   enc.KeyLabel,
    Algorithm:  enc.Algorithm,
    Ciphertext: enc.Ciphertext,
    Nonce:      enc.Nonce,
    Tag:        enc.Tag,
})
if err != nil {
    return err
}

fmt.Println(string(dec.Plaintext))
```

Payloads are limited to `revaulter.MaxPayloadSize` (100 KB), because they're sent to the browser to be processed. Encrypt larger data locally with a key that Revaulter wraps, which is what [`revaulter-edit`](/cli/revaulter-edit) does for files.

## Signing and verifying

`Sign` sends to the browser:

- `ES256`, `ES384`, `ES512`: the SHA-256, SHA-384, or SHA-512 digest of the message, respectively
- `Ed25519`: the message itself, up to `revaulter.MaxPayloadSize`
- `Ed25519ph`: the SHA-512 digest of the message
- ML-DSA (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`): a 64-byte hash of the message and the public key. The key must first be created in the web UI, under **Settings → Signing keys**

```go
res, err := client.Sign(ctx, revaulter.SignRequest{
    KeyLabel:  "release",
    Algorithm: revaulter.AlgorithmES256,
    Message:   manifest,
})
```

`res.Signature` holds the raw signature:

- `ES256`, `ES384`, `ES512`: 64, 96, or 132 bytes, in the IEEE P1363 `r||s` form
- `Ed25519` and `Ed25519ph`: 64 bytes
- ML-DSA: the standard FIPS 204 encoding

Verifying does not require the user's approval: it fetches the public signing key published on the server and checks the signature locally.

```go
err = client.Verify(ctx, revaulter.VerifyRequest{
    KeyLabel:  "release",
    Algorithm: revaulter.AlgorithmES256,
    Message:   manifest,
    Signature: res.Signature,
})
if errors.Is(err, revaulter.ErrInvalidSignature) {
    // The signature does not match the message
}
```

Signing keys must be published from the Revaulter web interface. Publishing attaches a proof signed by the anchor, which the library checks against the pinned anchor before returning the key. To verify many signatures, fetch the key once and reuse it:

```go
key, err := client.SigningPublicKey(ctx, "release", revaulter.AlgorithmES256)
if err != nil {
    return err
}

err = key.Verify(revaulter.VerifyRequest{Message: manifest, Signature: signature})
```

`key.PublicKey` is a standard `*ecdsa.PublicKey`, `ed25519.PublicKey`, or `*mldsa.PublicKey`, so you can also pass it to other libraries.

Unpublishing or deleting a key in the web UI stops an honest server from serving it. Because publication proofs do not expire, a compromised server could keep serving a key with its original proof. Verifiers that must stop trusting a key should also remove it from their configuration.

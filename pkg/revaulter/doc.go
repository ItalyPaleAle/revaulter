/*
Package revaulter is a client library for interacting with a [Revaulter] server.

Revaulter performs cryptographic operations with keys that never leave the user's browser: a client submits a request, the user approves it with a passkey, and the browser performs the operation locally and returns the result encrypted end-to-end.
This package implements the client side of that protocol, exposing the same low-level operations the revaulter-cli command offers: encrypting and decrypting messages, signing them, and verifying signatures.

# Getting started

Create a [Client] with the address of the server, a per-user request key, and the user's ID, then invoke one of the operations.
Every operation blocks until the user approves the request in their browser (or the context is canceled):

	client, err := revaulter.New(revaulter.Options{
		Server:     "https://revaulter.example.com",
		RequestKey: os.Getenv("REVAULTER_REQUEST_KEY"),
		UserID:     os.Getenv("REVAULTER_USER_ID"),
	})
	if err != nil {
		panic(err)
	}

	res, err := client.Encrypt(ctx, revaulter.EncryptRequest{
		KeyLabel:  "my-secret",
		Algorithm: revaulter.AlgorithmA256GCM,
		Plaintext: []byte("hello world"),
	})

# Verification codes

Every request carries a random verification code inside its end-to-end encrypted payload, which the web interface shows on the request.
Set [Options.OnRequestSubmitted] to show the code to the user too, so they can check that the request they approve is the one your application made: the server can't read the code, so it can't show it on a request it made up.

# Anchor pinning

Each user owns a hybrid (ES384 + ML-DSA-87) "anchor" key pair that signs the public keys the server advertises.
Clients check that the server presents the user's anchor, and refuse to proceed otherwise.

The simplest option is [Options.AnchorFingerprint], set to the fingerprint shown in the Revaulter web interface under Settings → User.
The client then checks the server's anchor against it on every connection, without using a trust store.

Otherwise, clients pin the anchor on first contact (the same Trust On First Use, or TOFU, model used by SSH for host keys) and refuse to proceed if it ever changes.
Pins are stored in a trust store shared with revaulter-cli, so an anchor pinned with "revaulter-cli trust" is already trusted by this package.
Pins are per user, and the user ID always comes from [Options.UserID] or from the trust store, never from the server.
[Options.UserID] is required when no anchor is pinned for the server yet, or when anchors for several users are. Otherwise, the client expects the user whose anchor is pinned.
Because pinning an anchor is a security decision, [Client] fails closed the first time it contacts a server unless [Options.ConfirmAnchor] is set.
Applications that can prompt a human should implement that callback. [AcceptAnchorOnFirstUse] pins whatever the server presents first, so it only protects later connections.

[Revaulter]: https://github.com/italypaleale/revaulter
*/
package revaulter

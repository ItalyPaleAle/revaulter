---
title: "Using the Revaulter CLI"
weight: 11
---

The Revaulter CLI (`revaulter-cli`) is the primary way to submit encrypt, decrypt, and sign requests. It ensures requests are End-to-End Encrypted as they are sent to the server.

## Installing the CLI

### Pre-compiled binary (recommended)

Download the latest release from [GitHub Releases](https://github.com/ItalyPaleAle/revaulter/releases). Binaries are available for Linux, macOS, Windows, and FreeBSD.

Each release also includes a `checksums.txt` with the SHA-256 of every archive and an `attestations.json` holding the [build provenance](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations) for each asset. To check an archive before extracting it:

```bash
gh attestation verify revaulter-<version>-<platform>.tar.gz \
  --repo ItalyPaleAle/revaulter
```

Pass `--bundle attestations.json` to verify against the downloaded bundle instead of querying GitHub's attestations API.

Each binary also has a [CycloneDX](https://cyclonedx.org) SBOM listing the dependencies compiled into it, named `revaulter-<version>-<platform>-<binary>.cdx.json`. The server's SBOM also lists the npm packages of the web client it embeds. The SBOMs are covered by `checksums.txt` and the attestations too.

### Docker

Mount a volume at `/data` to keep the trust store between runs. Pin your anchor once, with the values shown in the web UI under **Settings → User**:

```bash
docker run --rm \
  -v revaulter-trust:/data \
  ghcr.io/italypaleale/revaulter-cli:3 trust \
  --server https://revaulter.example.com \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --fingerprint 3f9a...e41c \
  --request-key AbCdEf0123456789GhIj
```

Every later command reuses that pin:

```bash
docker run --rm \
  -v revaulter-trust:/data \
  ghcr.io/italypaleale/revaulter-cli:3 encrypt \
  --server https://revaulter.example.com \
  --request-key AbCdEf0123456789GhIj \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label my-key \
  --value SGVsbG8
```

Commands that read a file or write their output to one also need the directory mounted, for example `-v "$PWD:/work"`. The container runs as a non-root user (UID 65532), so that user must be able to read and write those files.

## Commands

### `encrypt`

Submit an encryption request for approval.

```bash
revaulter-cli encrypt [flags]
```

| Flag | Short | Required | Description |
| --- | --- | --- | --- |
| `--server` | `-s` | Yes | Address of the Revaulter server (e.g. `https://revaulter.example.com`) |
| `--request-key` | `-k` | One of `--request-key` or `--request-key-file` is required | Per-user request key (shown in the web UI after registration), or a JWT from a trusted OIDC issuer. Mutually exclusive with `--request-key-file` |
| `--request-key-file` | | One of `--request-key` or `--request-key-file` is required | Path to a file containing the per-user request key. See [Reading the request key from a file](#reading-the-request-key-from-a-file) |
| `--user-id` | | Until an anchor is pinned, and with OIDC tokens | ID of the user the request is for, as shown in the web UI under **Settings → User**. See [Pinned users](#pinned-users) and [Authenticating with an OIDC token](#authenticating-with-an-oidc-token) |
| `--key-label` | `-l` | Yes | Name of the key to use: 1 to 24 letters, digits, and `_ . + -` (case-insensitive) |
| `--algorithm` | `-a` | No | AEAD algorithm identifier: `XC20P` (alias `xchacha20-poly1305`, the default), `A256GCM` (alias `aes-256-gcm`), or `C20P` (alias `chacha20-poly1305`). `A256GCM` and `C20P` are limited to about 2^32 encryptions per key label |
| `--message` | `-m` | One of `--message`, `--input`, or `--json` is required | The message to encrypt, as a UTF-8 string |
| `--input` | `-i` | One of `--message`, `--input`, or `--json` is required | Path to a file whose bytes will be encrypted. Use `-` to read from stdin |
| `--json` | | One of `--message`, `--input`, or `--json` is required | Path to a JSON file (or `-` to read from stdin) of shape `{"value":"<base64url>","additionalData":"<base64url>"}` (`additionaldata` is optional) |
| `--aad` | | No | Additional authenticated data, base64-encoded. Not allowed with `--json` |
| `--timeout` | `-t` | No | Timeout for the operation (number of seconds or Go duration, e.g. `5m`, `300`) |
| `--note` | `-n` | No | Message displayed alongside the request: up to 80 letters, digits, spaces, and `. / _ -` |
| `--output` | `-o` | No | Write the result to a file instead of stdout |
| `--format` | | No | Output format: only `json` is supported |
| `--insecure` | | No | Skip TLS certificate validation |
| `--no-h2c` | | No | Do not attempt HTTP/2 Cleartext when not using TLS |
| `--verbose` | `-V` | No | Show debug-level logs |

**Example (raw string):**

```bash
revaulter-cli encrypt \
  --server https://revaulter.example.com \
  --request-key AbCdEf0123456789GhIj \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label boot-disk \
  --message "Hello, world" \
  --note "boot unlock"
```

**Example (read plaintext from a file):**

```bash
revaulter-cli encrypt \
  --server https://revaulter.example.com \
  --request-key AbCdEf0123456789GhIj \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label boot-disk \
  --input ./secret.bin
```

**Example (JSON input):**

```bash
echo '{"value":"SGVsbG8"}' | revaulter-cli encrypt \
  --server https://revaulter.example.com \
  --request-key AbCdEf0123456789GhIj \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label boot-disk \
  --json -
```

---

### `decrypt`

Submit a decryption request for approval.

```bash
revaulter-cli decrypt [flags]
```

| Flag | Short | Required | Description |
| --- | --- | --- | --- |
| `--server` | `-s` | Yes | Address of the Revaulter server (e.g. `https://revaulter.example.com`) |
| `--request-key` | `-k` | One of `--request-key` or `--request-key-file` is required | Per-user request key (shown in the web UI after registration), or a JWT from a trusted OIDC issuer. Mutually exclusive with `--request-key-file` |
| `--request-key-file` | | One of `--request-key` or `--request-key-file` is required | Path to a file containing the per-user request key. See [Reading the request key from a file](#reading-the-request-key-from-a-file) |
| `--user-id` | | Until an anchor is pinned, and with OIDC tokens | ID of the user the request is for, as shown in the web UI under **Settings → User**. See [Pinned users](#pinned-users) and [Authenticating with an OIDC token](#authenticating-with-an-oidc-token) |
| `--key-label` | `-l` | When not using `--json` | Name of the key used to encrypt the value |
| `--algorithm` | `-a` | When not using `--json` | AEAD algorithm identifier used to encrypt the value: `XC20P` (alias `xchacha20-poly1305`), `A256GCM` (alias `aes-256-gcm`), or `C20P` (alias `chacha20-poly1305`) |
| `--value` | `-m` | One of `--value` or `--json` is required | The ciphertext to decrypt, base64-encoded |
| `--tag` | `-g` | When not using `--json` | Authentication tag, base64-encoded |
| `--nonce` | | When not using `--json` | Nonce/IV, base64-encoded |
| `--aad` | | No | Additional authenticated data, base64-encoded. Not allowed with `--json` |
| `--json` | `-j` | One of `--value` or `--json` is required | Path to a JSON file (or `-` to read from stdin) with the output of `encrypt`, which includes the key label and algorithm. Mutually exclusive with `--key-label`, `--algorithm`, `--value`, `--tag`, `--nonce`, and `--aad` |
| `--timeout` | `-t` | No | Timeout for the operation (number of seconds or Go duration, e.g. `5m`, `300`) |
| `--note` | `-n` | No | Message displayed alongside the request: up to 80 letters, digits, spaces, and `. / _ -` |
| `--output` | `-o` | No | Write the result to a file instead of stdout |
| `--format` | | No | Output format: `json` (default) for a JSON envelope, or `raw` to write the decrypted plaintext as raw bytes |
| `--insecure` | | No | Skip TLS certificate validation |
| `--no-h2c` | | No | Do not attempt HTTP/2 Cleartext when not using TLS |
| `--verbose` | `-V` | No | Show debug-level logs |

**Example:**

```bash
revaulter-cli decrypt \
  --server https://revaulter.example.com \
  --request-key AbCdEf0123456789GhIj \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label boot-disk \
  --algorithm XC20P \
  --value <base64-ciphertext> \
  --nonce <base64-nonce> \
  --tag <base64-tag>
```

**Example (JSON input, piping the output of `encrypt`):**

```bash
revaulter-cli encrypt --message "secret" ... \
  | revaulter-cli decrypt \
    --server https://revaulter.example.com \
    --request-key AbCdEf0123456789GhIj \
    --user-id 00000000-0000-0000-0000-000000000000 \
    --json - \
    --format raw
```

**Example (write the plaintext to a file):**

```bash
revaulter-cli decrypt \
  --server https://revaulter.example.com \
  --request-key AbCdEf0123456789GhIj \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label boot-disk \
  --algorithm XC20P \
  --value <base64-ciphertext> \
  --nonce <base64-nonce> \
  --tag <base64-tag> \
  --output /tmp/decrypted.bin \
  --format raw
```

---

### `sign`

Submit a signing request for approval.
The CLI derives the bytes sent to the browser from the selected signing algorithm:

- `ES256`, `ES384`, `ES512`: the CLI hashes the input with SHA-256, SHA-384, or SHA-512 and sends the 32-, 48-, or 64-byte digest
- `Ed25519`: the CLI sends the raw message bytes, up to 100 KB
- `Ed25519ph`: the CLI hashes the input with SHA-512 and sends the 64-byte digest
- `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87` (post-quantum): the CLI hashes the input together with the key's public key and sends the 64-byte result. Create the key under **Settings → Signing keys** first, so the server has the public key

```bash
revaulter-cli sign [flags]
```

| Flag | Short | Required | Description |
| --- | --- | --- | --- |
| `--server` | `-s` | Yes | Address of the Revaulter server |
| `--request-key` | `-k` | One of `--request-key` or `--request-key-file` is required | Per-user request key, or a JWT from a trusted OIDC issuer. Mutually exclusive with `--request-key-file` |
| `--request-key-file` | | One of `--request-key` or `--request-key-file` is required | Path to a file containing the per-user request key. See [Reading the request key from a file](#reading-the-request-key-from-a-file) |
| `--user-id` | | Until an anchor is pinned, and with OIDC tokens | ID of the user the request is for, as shown in the web UI under **Settings → User**. See [Pinned users](#pinned-users) and [Authenticating with an OIDC token](#authenticating-with-an-oidc-token) |
| `--key-label` | `-l` | Yes | Name of the signing key: 1 to 24 letters, digits, and `_ . + -` (case-insensitive) |
| `--algorithm` | `-a` | Yes | Signing algorithm identifier: `ES256`, `ES384`, `ES512`, `Ed25519`, `Ed25519ph`, `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87` |
| `--input` | `-i` | One of `--input` or `--digest` is required | Path to the message file to sign. Use `-` for stdin. With `ES256`, `ES384`, `ES512`, `Ed25519ph`, and ML-DSA, the CLI hashes the file locally, so it can be of any size. With `Ed25519`, the file is limited to 100 KB |
| `--digest` | `-d` | One of `--input` or `--digest` is required | A pre-computed digest, encoded as hex or base64url. Supported only for `ES256` (32-byte SHA-256), `ES384` (48-byte SHA-384), `ES512` (64-byte SHA-512), and `Ed25519ph` (64-byte SHA-512). Mutually exclusive with `--format jws` |
| `--format` | | No | Output format: `json` (default) for a JSON envelope with the base64url signature, `jws` for a compact JWS, or `raw` for the raw signature: 64, 96, or 132 bytes for `ES256`, `ES384`, or `ES512`, 64 bytes for `Ed25519` and `Ed25519ph`, and 2,420, 3,309, or 4,627 bytes for `ML-DSA-44`, `ML-DSA-65`, and `ML-DSA-87`. `jws` requires `--input` and isn't supported for `Ed25519ph` |
| `--jws-header` | | No | JSON fragment merged into the default protected header when building a JWS from `--input`. The `alg` field is always forced to the JOSE name of `--algorithm`: `ES256`, `ES384`, `ES512`, `EdDSA`, or the ML-DSA name |
| `--timeout` | `-t` | No | Timeout for the operation |
| `--note` | `-n` | No | Message displayed alongside the request: up to 80 letters, digits, spaces, and `. / _ -` |
| `--output` | `-o` | No | Write the result to a file instead of stdout |
| `--insecure` | | No | Skip TLS certificate validation |
| `--no-h2c` | | No | Do not attempt HTTP/2 Cleartext when not using TLS |
| `--verbose` | `-V` | No | Show debug-level logs |

**Examples:**

Sign a file (default output is a JSON envelope containing the base64url `r || s` signature):

```bash
revaulter-cli sign \
  --server https://revaulter.example.com \
  --request-key AbCdEf0123456789GhIj \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label release-signing \
  --algorithm ES256 \
  --input manifest.json
```

Sign data piped from stdin:

```bash
echo "hello" | revaulter-cli sign \
  --server https://revaulter.example.com \
  --request-key AbCdEf0123456789GhIj \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label release-signing \
  --algorithm ES256 \
  --input -
```

Sign a pre-computed SHA-256 digest, for tools that already hash the data:

```bash
revaulter-cli sign \
  --server https://revaulter.example.com \
  --request-key AbCdEf0123456789GhIj \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label release-signing \
  --algorithm ES256 \
  --digest d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592
```

Emit a compact JWS over a file, merging a custom `kid` into the protected header:

```bash
revaulter-cli sign \
  --server https://revaulter.example.com \
  --request-key AbCdEf0123456789GhIj \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label release-signing \
  --algorithm ES256 \
  --input manifest.json \
  --format jws \
  --jws-header '{"kid":"release-signing-2026"}'
```

Write only the raw 64-byte `r || s` signature to a file, for pipelines that verify with a separate tool:

```bash
revaulter-cli sign \
  --server https://revaulter.example.com \
  --request-key AbCdEf0123456789GhIj \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label release-signing \
  --algorithm ES256 \
  --input manifest.json \
  --format raw \
  --output manifest.sig
```

> ECDSA and ML-DSA signatures are non-deterministic. Signing the same input twice produces two different signatures, and both are valid.
>
> `Ed25519` signatures are deterministic for a fixed key and message.

---

### `trust`

Pin your account's anchor public keys in the local trust store.

```bash
revaulter-cli trust [flags]
```

Commands that talk to the server (`encrypt`, `decrypt`, `sign`, `ssh-agent`) check that the server presents the pinned anchor, and refuse to proceed if it changes unexpectedly. This stops a compromised server from swapping in keys of its own.

Run this once per account and machine. The recommended way is to copy the command shown in the web UI under **Settings → User**, which passes your anchor fingerprint with `--fingerprint`. When the request key is enabled, the CLI checks the server against the fingerprint right away. Without it, the CLI pins the fingerprint without connecting to the server, and checks the server against it the next time it connects.

Without `--fingerprint`, the CLI fetches the anchor from the server and pins it on first use (TOFU). In interactive use it shows the fingerprint and asks you to confirm it matches the one in the web UI. `--yes` pins it without asking, which trusts the server on first contact.

If the anchor is already pinned and matches, the command exits successfully. If a different anchor is pinned, `--fingerprint` fails unless you also pass `--replace`.

#### Pinned users

Anchors are pinned per user, so commands need your user ID, shown in the web UI under **Settings → User**:

- Until an anchor is pinned for the server, pass it with `--user-id`.
- After that, commands use the user whose anchor is pinned, so you can leave `--user-id` out.
- If you pin anchors for several users on the same server, pass `--user-id` every time.

The default trust store path is `<user-config-dir>/revaulter-cli/trust.json` (e.g. `~/.config/revaulter-cli/trust.json` on Linux). Override it with the `TRUST_STORE_PATH` environment variable or the `--trust-store` flag.

| Flag | Short | Required | Description |
| --- | --- | --- | --- |
| `--server` | `-s` | Yes | Address of the Revaulter server |
| `--fingerprint` | | No | Anchor fingerprint to pin, as shown in the web UI under **Settings → User**. Requires `--user-id`. Mutually exclusive with `--yes` |
| `--replace` | | No | Replace a different anchor that's already pinned for the user. Requires `--fingerprint` |
| `--request-key` | `-k` | Unless `--fingerprint` is set | Per-user request key used to authenticate with the server, or a JWT from a trusted OIDC issuer. Mutually exclusive with `--request-key-file` |
| `--request-key-file` | | Unless `--fingerprint` is set | Path to a file containing the per-user request key. See [Reading the request key from a file](#reading-the-request-key-from-a-file) |
| `--user-id` | | Until an anchor is pinned, with `--fingerprint`, and with OIDC tokens | ID of the user, as shown in the web UI under **Settings → User**. See [Pinned users](#pinned-users) |
| `--trust-store` | | No | Path to the anchor trust store file (defaults to `<user-config-dir>/revaulter-cli/trust.json`) |
| `--yes` | `-y` | No | Pin the server's anchor without prompting, trusting the server on first contact |
| `--insecure` | | No | Skip TLS certificate validation |
| `--no-h2c` | | No | Do not attempt HTTP/2 Cleartext when not using TLS |
| `--verbose` | `-V` | No | Show debug-level logs |

**Example (fingerprint copied from the web UI):**

```bash
revaulter-cli trust \
  --server https://revaulter.example.com \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --fingerprint 3f9a...e41c
```

**Example (TOFU, asks for confirmation):**

```bash
revaulter-cli trust \
  --server https://revaulter.example.com \
  --request-key AbCdEf0123456789GhIj \
  --user-id 00000000-0000-0000-0000-000000000000
```

> The `encrypt`, `decrypt`, `sign`, and `ssh-agent` commands also accept `--trust-store` to point at a non-default trust store, and `--no-trust-store` to skip anchor verification entirely (equivalent to SSH's `StrictHostKeyChecking=no`).

---

### `ssh-agent`

Run a local SSH agent that routes signing requests through Revaulter. Available on Unix systems only (Linux, macOS, BSD).

```bash
revaulter-cli ssh-agent [flags]
```

The agent listens on a Unix socket. SSH clients with `SSH_AUTH_SOCK` pointing at the socket send each signing request through Revaulter, where the key holder approves it in the browser with a passkey. The private key never leaves the browser: the server stores only public keys, and the agent receives only signatures. The signing key for `--key-label` must already be published: create and publish it in the web UI under **Settings → Signing keys**.

The agent signs only SSH logins and git signatures (see [Signing git commits](/examples/signing-git-commits/)), refusing anything else. With `--allow-pam`, it also signs PAM authentications from `pam_ssh_agent_auth` and `pam_rssh`, with `challenge=pam_ssh_agent_auth` (see [Use the agent for sudo](/examples/authenticate-to-ssh-servers/#use-the-agent-for-sudo)). Use the key only with the agent: a signature you approve for something else could be used to log in to your SSH servers.

> Pin your anchor with `revaulter-cli trust` before running the agent, especially in non-interactive environments.

For a full setup walkthrough (including installing the public key in `authorized_keys`), see [Authenticate to SSH servers](/examples/authenticate-to-ssh-servers/).

| Flag | Short | Required | Description |
| --- | --- | --- | --- |
| `--server` | `-s` | Yes | Address of the Revaulter server |
| `--request-key` | `-k` | One of `--request-key` or `--request-key-file` is required | Per-user request key, or a JWT from a trusted OIDC issuer. Mutually exclusive with `--request-key-file` |
| `--request-key-file` | | One of `--request-key` or `--request-key-file` is required | Path to a file containing the per-user request key. See [Reading the request key from a file](#reading-the-request-key-from-a-file) |
| `--user-id` | | Until an anchor is pinned, and with OIDC tokens | ID of the user the request is for, as shown in the web UI under **Settings → User**. See [Pinned users](#pinned-users) and [Authenticating with an OIDC token](#authenticating-with-an-oidc-token) |
| `--key-label` | `-l` | Yes | Logical key label for the signing key |
| `--algorithm` | `-a` | No | Signing algorithm: `ES256` (default), `ES384`, `ES512`, or `Ed25519` (`ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, or `ssh-ed25519`). `Ed25519ph` and ML-DSA are not supported |
| `--socket` | | No | Path to the Unix socket (defaults to `$XDG_RUNTIME_DIR/revaulter/ssh-agent-<key-label>.sock`, or a private per-user directory under `$TMPDIR` if `XDG_RUNTIME_DIR` is unset). The socket is created with `0600` permissions |
| `--comment` | | No | Comment attached to the SSH key (default: `revaulter/<key-label>`) |
| `--allow-pam` | | No | Also sign PAM authentications (`pam_ssh_agent_auth` format), such as `sudo` over a forwarded agent |
| `--notify` | | No | Show a desktop notification with the verification code when an approval request is submitted (supported on macOS and Linux) |
| `--notify-hide-note` | | No | Omit the approval note from desktop notifications, showing only the verification code. Requires `--notify` |
| `--timeout` | `-t` | No | Per-sign-operation timeout (number of seconds or Go duration). Defaults to 5 minutes |
| `--note` | `-n` | No | Extra text added to the approval note shown in the browser, up to 66 characters. The note starts with `SSH auth`, `Git signature`, or `PAM auth`, followed by request details when they fit (for example `SSH auth laptop as deploy` or `PAM auth laptop sudo as alice on web1`) |
| `--trust-store` | | No | Path to the anchor trust store file |
| `--no-trust-store` | | No | Skip anchor pinning and hybrid bundle verification (equivalent to SSH's `StrictHostKeyChecking=no`) |
| `--insecure` | | No | Skip TLS certificate validation |
| `--no-h2c` | | No | Do not attempt HTTP/2 Cleartext when not using TLS |
| `--verbose` | `-V` | No | Show debug-level logs |

**Example:**

```bash
revaulter-cli ssh-agent \
  --server https://revaulter.example.com \
  --request-key AbCdEf0123456789GhIj \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label ssh-main \
  --algorithm ES256
```

On startup the agent prints an `export SSH_AUTH_SOCK=...` line on stderr. Evaluate it in the shell where you will use `ssh`:

```bash
export SSH_AUTH_SOCK='/run/user/1000/revaulter/ssh-agent-ssh-main.sock'
ssh user@prod.example.com
```

To list the SSH public key managed by the agent (for example to copy into `~/.ssh/authorized_keys`):

```bash
SSH_AUTH_SOCK=/run/user/1000/revaulter/ssh-agent-ssh-main.sock ssh-add -L
```

The agent stops on `Ctrl-C` or `SIGTERM` and removes its socket on exit.

#### Desktop notifications

Pass `--notify` to show a desktop notification with the request's verification code whenever the agent submits a signing request, so you don't need to keep the agent's terminal visible. If a notification can't be sent, the agent logs a warning, and the request continues as usual. Add `--notify-hide-note` to omit the approval note from notifications (for example, to avoid showing host or user details on a lock screen).

**On macOS**, notifications appear as coming from **Script Editor**, which macOS doesn't list in its settings until it has sent a notification. Before you use `--notify` for the first time, run this command in Terminal, and allow the notifications if macOS asks:

```bash
osascript -e 'display notification "Test"'
```

If you don't see the test notification, allow notifications for Script Editor in **System Settings → Notifications**. The agent can't tell when macOS hides a notification, so it doesn't log a warning when that happens. Choose the **Alerts** style there to keep notifications on screen until you close them. The agent doesn't dismiss notifications on macOS.

**On Linux**, notifications require a desktop session. They're dismissed once the request is approved, denied, or expires, or when the agent stops. Some desktops may hide them sooner.

---

### `check`

Verify that a Revaulter server serves unmodified web client assets, as signed by Revaulter's release workflow, with the expected security headers. The check shows only what the server serves at that moment. See [Verifying the web client's integrity](/advanced/web-client-integrity/) for the trust model and when to run this.

```bash
revaulter-cli check --server https://revaulter.example.com
```

| Flag | Short | Required | Description |
| --- | --- | --- | --- |
| `--server` | `-s` | Yes | Address of the Revaulter server |
| `--timeout` | `-t` | No | Overall timeout for the check (e.g. `60s`, `2m`). Defaults to 60s |
| `--min-version` | | No | Fail if the server runs a release older than this version (e.g. `x.y.z`). Without it, the CLI only warns when the server is older than the CLI itself |
| `--no-rekor-fallback` | | No | Don't query the Rekor transparency log when the signature bundle can't be verified on its own |
| `--insecure` | | No | Skip TLS certificate validation |
| `--no-h2c` | | No | Do not attempt HTTP/2 Cleartext when not using TLS |
| `--verbose` | `-V` | No | Show debug-level logs |

---

### `version`

Print the CLI version.

```bash
revaulter-cli version
```

## Reading the request key from a file

Every command that connects to a server accepts the request key either inline with `--request-key`, or from a file with `--request-key-file`. The two flags are mutually exclusive, and exactly one of them is required.

```bash
install -m 600 /dev/null /etc/revaulter/request-key
echo -n 'AbCdEf0123456789GhIj' > /etc/revaulter/request-key

revaulter-cli decrypt \
  --server https://revaulter.example.com \
  --request-key-file /etc/revaulter/request-key \
  --json encrypted-key.json
```

## Authenticating with an OIDC token

If you enabled **OIDC tokens** in the web UI (under **Settings → Request auth**), you can pass a short-lived JWT from one of your trusted issuers as the request key, and your user ID with `--user-id`. For example, in a GitHub Actions workflow with `id-token: write` permission:

```bash
token="$(curl -sSf \
  -H "Authorization: Bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
  "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=https://revaulter.example.com" | jq -r .value)"

revaulter-cli sign \
  --server https://revaulter.example.com \
  --request-key "$token" \
  --user-id "<your user ID>" \
  --key-label release-signing \
  --algorithm ES256 \
  --input dist/myapp
```

You can also pass the token in a file with `--request-key-file`. The CLI reads the file again for every request, so a long-running `ssh-agent` keeps working when the file is renewed in place, as with a Kubernetes projected service account token.

See [Authenticating with OIDC tokens](/docs/oidc-authentication/) for how to set up the trusted issuers.

## Verification codes

After submitting a request, the CLI prints its verification code:

```text
Verification code: 🐙 🐷 🔥 (K7F 3QX)
```

The web UI shows the same code on the request, as emojis by default (click it to switch to text). Approve a request only if the codes match: because the code is encrypted end-to-end, a forged request will show a different code.

To print only one format, set `REVAULTER_VERIFICATION_CODE` to `emoji` or `text`. The `ssh-agent` command logs each request's code.

## How it works

When you run `revaulter-cli encrypt`, `decrypt`, or `sign`, the CLI:

1. Fetches the user's public encryption key from the server, and checks that it's signed by the user's anchor
2. Generates a new MLKEM1024-P384 (ML-KEM-1024 + P-384) key pair, which the browser encrypts the response to
3. Encrypts the request payload end-to-end to the user's public key, together with a random verification code
4. Submits the encrypted request to the server
5. Long-polls for the result, authenticating with the result token the server returned in step 4
6. Decrypts the response envelope locally using its ephemeral private key

The server never has access to the plaintext request or response data.

## Output

By default, the CLI writes a JSON envelope to stdout, or to the file in `--output`. All binary values in it are base64url-encoded.

- `encrypt` writes the ciphertext with its `nonce` and `tag`, plus the `algorithm` and `keyLabel` used. Pass this JSON to `decrypt --json` as-is.
- `decrypt` writes the plaintext in `value`. `--format raw` writes the plaintext bytes instead, for piping into other commands or saving binary data.
- `sign` writes the `signature`, with the `keyLabel`, `algorithm`, and `signingKeyId` (the JWK thumbprint of the signing key). `--format jws` writes a compact JWS, and `--format raw` writes the raw signature bytes.

## Exit codes

- **0**: the operation completed successfully
- **Non-zero**: the request was denied, canceled, or expired, or an error occurred (details are printed to stderr)

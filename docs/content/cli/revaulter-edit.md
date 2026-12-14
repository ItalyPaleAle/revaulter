---
title: "Encrypting local files with revaulter-edit"
weight: 12
---

`revaulter-edit` is a small utility for keeping local text files encrypted: notes, `.env` files, recovery codes, TLS keys, anything you want on disk but not in cleartext. Opening a file asks Revaulter to unwrap its encryption key, which you approve in the browser with your passkey, exactly like any other Revaulter operation.

## Installing

`revaulter-edit` ships in the same [release archives](https://github.com/ItalyPaleAle/revaulter/releases) as `revaulter-cli`, for Linux, macOS, Windows, and FreeBSD.

There's also a container image: `ghcr.io/italypaleale/revaulter-edit:3`. See [Using Docker](#using-docker) below.

## How it works

Each file is encrypted locally with its own random 256-bit key and saved in [JWE](https://datatracker.ietf.org/doc/html/rfc7516) format.

That key is never stored on disk in cleartext. Revaulter wraps it with the same `encrypt` operation the CLI uses, and the JWE-protected header stores the wrapped key along with the key label and algorithm needed to unwrap it. Opening the file sends a `decrypt` request to Revaulter, and once you approve it in the browser, the file's contents are decrypted locally.

> Before approving, check that the request's verification code matches the one `revaulter-edit` prints, as described in [Verification codes](/cli/revaulter-cli/#verification-codes).

Only the wrapped key is sent to Revaulter. The file's contents never leave your machine, so `revaulter-edit` works with larger files too.

> Each encrypted file is encoded as JWE and includes this info in the protected header:
>
> ```json
> {
>   "alg": "dir",
>   "enc": "A256GCM",
>   "revaulter": {
>     "v": 1,
>     "server": "https://revaulter.example.com",
>     "keyLabel": "notes",
>     "algorithm": "XC20P",
>     "wrappedKey": "<base64url>",
>     "wrappedKeyNonce": "<base64url>",
>     "wrappedKeyTag": "<base64url>"
>   }
> }
> ```

## Commands

`revaulter-edit` has three subcommands, and they all take the path of a local file.

`edit` is the default: running `revaulter-edit FILE` is the same as `revaulter-edit edit FILE`.

### `edit`

Decrypts the file and opens it in your editor. Every time the editor saves, the contents are encrypted again and written back.

```bash
revaulter-edit [edit] [flags] FILE
```

If the file does not exist, a new random key is generated and wrapped with Revaulter, and the file is created the first time the editor saves.

The editor is taken from `--editor`, then from the `$VISUAL` and `$EDITOR` environment variables.

Editors that open the file in an existing window and return right away, such as `code` (Visual Studio Code) and `subl` (Sublime Text), are launched with the `--wait` flag automatically, so the session lasts as long as the file is open. Pass `--no-auto-wait` to omit it.

#### Where the decrypted contents go

The decrypted contents are written only to a temporary file, in a directory that only your user can access. The directory is created in `$XDG_RUNTIME_DIR` if it's set, then in `/dev/shm` on Linux, which are usually kept in memory. Otherwise, it goes in the system's temporary directory, which is on disk on macOS and Windows.

When the editor exits, every file in that directory is overwritten with zeros, including backups that some editors save next to the file, and then the directory is deleted. The same happens when you close the terminal or stop `revaulter-edit` with `kill`: the editor is stopped first, and anything it saved is still encrypted and written to the file.

If `revaulter-edit` can't clean up, for example because it crashed or was killed with `kill -9`, the next `edit` deletes the directory it left behind.

`vim`, `nvim`, `gvim`, and `mvim` are launched with `-i NONE -n -c "silent! set nobackup noundofile"`, so they don't keep copies of the contents in their history, swap, backup, or undo files. Passing your own `-i` in the editor command replaces `-i NONE`. This isn't done for `vi`, since on some systems it isn't vim and rejects those options: use `vim` as your editor to get it.

All of this is best-effort:

- On SSDs, and on copy-on-write file systems such as APFS and Btrfs, the old contents can survive elsewhere on the disk after they're overwritten.
- Editors and their plugins can keep copies elsewhere, such as the local history of Visual Studio Code.
- A copy of the contents can end up in swap space when the system is low on memory.

### `cat`

Decrypts the file and writes its contents to stdout (logs go to stderr):

```bash
revaulter-edit cat [flags] FILE
```

### `write`

Reads the new contents of the file from stdin, encrypts them, and writes them back:

```bash
revaulter-edit write [flags] FILE
```

This is the counterpart of `cat`, for writing a file without opening an editor. Use it to encrypt a file that already exists in cleartext:

```bash
revaulter-edit write secrets.txt.enc < secrets.txt
```

To update one from a script:

```bash
echo "my-secret-pw" | revaulter-edit write password.enc
```

Or to edit one with an editor that `revaulter-edit` can't launch itself, for example from inside a container:

```bash
revaulter-edit cat secrets.txt > /tmp/secrets
"$EDITOR" /tmp/secrets
revaulter-edit write secrets.txt < /tmp/secrets
```

If the file already exists, its key is unwrapped and reused, so only the contents change. If it doesn't, a new random key is generated and wrapped, as with `edit`.

Reading and writing are two separate operations, so the round trip above needs two approvals.

#### Changing a file's key

An existing file always keeps its key, so `edit` and `write` fail if `--key-label` or `--server` differs from the file's. To re-encrypt a file with a new random key, for example if the old one may be compromised or to move it to another key label, pass `--rotate-key` to `write`:

```bash
revaulter-edit cat secrets.txt > /tmp/secrets
revaulter-edit write --rotate-key --key-label prod-v2 secrets.txt < /tmp/secrets
```

The new key is wrapped with `--key-label`, or with the file's current label if you don't set one, and with the server from `--server`. The old key isn't unwrapped, so `write --rotate-key` needs only one approval.

`write` refuses to replace the contents of a file with nothing unless you pass `--allow-empty`, so a pipe that produced no output doesn't silently empty the file.

## Flags

All subcommands accept these flags, except where noted.

| Flag | Short | Required | Description |
| ------ | ------- | ---------- | ------------- |
| `--server` | `-s` | Yes | Address of the Revaulter server (e.g. `https://revaulter.example.com`). Can also be passed as env var `REVAULTER_SERVER` |
| `--request-key` | `-k` | One of `--request-key` or `--request-key-file` is required | Per-user request key (shown in the web UI after registration), or a JWT from a trusted OIDC issuer. Can also be passed as env var `REVAULTER_REQUEST_KEY`. Mutually exclusive with `--request-key-file` |
| `--request-key-file` | | One of `--request-key` or `--request-key-file` is required | Path to a file containing the per-user request key, or a JWT from a trusted OIDC issuer. A JWT is read from the file again for every request, so it can be a token that's refreshed in place, such as a Kubernetes service account token, even while you're editing. Can also be passed as env var `REVAULTER_REQUEST_KEY_FILE`. Mutually exclusive with `--request-key` |
| `--user-id` | | Until an anchor is pinned, and with OIDC tokens | ID of the user the request is for, as shown in the web UI under **Settings → User**. See [Pinned users](/cli/revaulter-cli/#pinned-users). Can also be passed as env var `REVAULTER_USER_ID` |
| `--key-label` | `-l` | For new files | Logical key label used to wrap the file's encryption key. Can also be passed as env var `REVAULTER_KEY_LABEL`. Existing files keep their own label, and `edit` and `write` fail if a different one is passed (unless `write --rotate-key` is used) |
| `--algorithm` | `-a` | No | Algorithm used to wrap the encryption key on file creation or `--rotate-key`: `XC20P` (default), `A256GCM`, or `C20P`. Existing files keep their algorithm otherwise |
| `--editor` | | No | For `edit` only: editor to launch. Defaults to the `VISUAL` or `EDITOR` env var |
| `--no-auto-wait` | | No | For `edit` only: do not add the `--wait` flag to editors that need it, such as `code` and `subl` |
| `--allow-empty` | | No | For `write` only: allow replacing the contents of the file with nothing |
| `--rotate-key` | | No | For `write` only: encrypt the file with a new random key instead of reusing its key. See [Changing a file's key](#changing-a-files-key) |
| `--timeout` | `-t` | No | Timeout for the approval request, as a Go duration (e.g. `5m`) |
| `--note` | `-n` | No | Message displayed alongside the request. Defaults to the name of the file |
| `--insecure` | | No | Skip TLS certificate validation |
| `--no-h2c` | | No | Do not attempt connecting with HTTP/2 Cleartext when not using TLS |
| `--trust-store` | | No | Path to the anchor trust store, shared with `revaulter-cli` |
| `--no-trust-store` | | No | Skip anchor pinning and hybrid bundle verification |
| `--verbose` | `-V` | No | Show debug-level logs |

Anchor pinning works exactly as it does for `revaulter-cli`, and uses the same trust store. A server pinned with `revaulter-cli trust` is already trusted by `revaulter-edit`.

## Examples

Set the connection details once, then keep the commands short:

```bash
export REVAULTER_SERVER="https://revaulter.example.com"
export REVAULTER_REQUEST_KEY="AbCdEf0123456789GhIj"
export REVAULTER_USER_ID="00000000-0000-0000-0000-000000000000"
export REVAULTER_KEY_LABEL="notes"
```

Create a new encrypted file, or edit an existing one:

```bash
revaulter-edit ~/notes/recovery-codes.txt
```

Read a file without opening an editor:

```bash
revaulter-edit cat ~/notes/recovery-codes.txt
```

Load an encrypted `.env` file into the environment of a single command:

```bash
set -a
eval "$(revaulter-edit cat ~/projects/app/.env.enc)"
set +a
```

Edit with VS Code, which is launched with `--wait` automatically:

```bash
revaulter-edit --editor code ~/notes/recovery-codes.txt
```

## Using Docker

The container image has no editor, so it's built around `cat` and `write`, which cover reading a file, encrypting one, and updating one from a script.

To edit inside the container, supply an editor with `--editor` or `EDITOR`. It has to be statically linked, since the image has no shared libraries and no terminfo database. A `busybox-static` from the host works:

```bash
-v /bin/busybox:/bin/busybox:ro --editor "/bin/busybox vi"
```

Two volumes matter:

- The directory holding the files to work on, so the container can read and write them.
- A volume for the trust store, at `/data`. Anchor pins are saved there. Without it, every run is a first contact: each command asks to pin the anchor again, and fails when there's no terminal to ask on.

Pin your anchor once, into a volume that later runs reuse, with the values shown in the web UI under **Settings → User**:

```bash
docker run --rm \
  -v revaulter-trust:/data \
  ghcr.io/italypaleale/revaulter-cli:3 trust \
  --server https://revaulter.example.com \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --fingerprint 3f9a...e41c \
  --request-key "$REVAULTER_REQUEST_KEY"
```

Then read and write files. These commands need no terminal, so they work in scripts:

```bash
docker run --rm \
  -v revaulter-trust:/data -v "$PWD:/work" \
  -e REVAULTER_SERVER -e REVAULTER_REQUEST_KEY -e REVAULTER_USER_ID \
  ghcr.io/italypaleale/revaulter-edit:3 cat /work/secrets.txt

docker run --rm -i \
  -v revaulter-trust:/data -v "$PWD:/work" \
  -e REVAULTER_SERVER -e REVAULTER_REQUEST_KEY -e REVAULTER_USER_ID -e REVAULTER_KEY_LABEL \
  ghcr.io/italypaleale/revaulter-edit:3 write /work/secrets.txt < secrets.txt
```

To edit a file on the host, use the same two commands. Only your own editor writes the contents to the host in cleartext:

```bash
docker run --rm -v revaulter-trust:/data -v "$PWD:/work" \
  -e REVAULTER_SERVER -e REVAULTER_REQUEST_KEY -e REVAULTER_USER_ID \
  ghcr.io/italypaleale/revaulter-edit:3 cat /work/secrets.txt > /tmp/secrets
"$EDITOR" /tmp/secrets
docker run --rm -i -v revaulter-trust:/data -v "$PWD:/work" \
  -e REVAULTER_SERVER -e REVAULTER_REQUEST_KEY -e REVAULTER_USER_ID \
  ghcr.io/italypaleale/revaulter-edit:3 write /work/secrets.txt < /tmp/secrets
```

The container runs as a non-root user (UID 65532), so that user must be able to read and write the mounted files and the trust store volume.

## Notes and limitations

- Each save re-encrypts the whole file with a fresh nonce, but reuses the same content encryption key. Only opening the file requires approval, so a long editing session costs a single approval.
- `cat` fails if the file does not exist: only `edit` and `write` create files.
- The file records the server it was encrypted with. If `--server` points at a different server, `edit` and `write` fail, and `cat` warns and then fails to unwrap the key, because only the original user's keys can unwrap it.

---
title: "Authenticate to SSH servers"
weight: 40
---

`revaulter-cli` can run as an SSH agent. SSH clients ask the local agent to sign authentication challenges, and the agent sends each one to Revaulter as a sign request, so the key holder approves it in the browser with their passkey.

The private signing key never exists on the SSH client or server: the SSH server only needs the public key in `authorized_keys`.

## 1. Create the signing key in the UI

Create the signing key before using the SSH agent:

1. Open the Revaulter web UI and sign in.
2. Open **Settings**.
3. Go to **Signing keys**.
4. Create or generate a signing key for the key label you want to use, for example `ssh-main`. Use this key only with the SSH agent, since a signature you approve for something else could be used to log in to your SSH servers.  
   ![Screenshot of the Revaulter settings UI, inside the "Signing keys", showing the creation of a signing key called "ssh-main"](/docs/img/create-signing-key.webp)
5. Publish the key.  
   Publishing is required for SSH agent use. It attaches an anchor-signed publication proof to the key, and the agent refuses to advertise a key that does not carry one.  
   Without that proof the agent has no way to tell your key apart from one the server made up, and a substituted key copied into `authorized_keys` would authorize whoever controls it.

## 2. Trust your anchor

In the web UI, open **Settings → User**, and copy the `revaulter-cli trust` command shown under **Anchor fingerprint**. Run it once. It pins your anchor fingerprint locally, so the CLI and SSH agent refuse to work with a server that presents keys that aren't yours. The command includes your request key, so the CLI checks the server right away.

```sh
revaulter-cli trust \
  --server https://revaulter.example.com \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --fingerprint 3f9a...e41c \
  --request-key AbCdEf0123456789GhIj
```

## 3. Start the SSH agent

Start the agent with the same key label you created in the UI.
The default algorithm is `ES256`, but `ES384`, `ES512`, and `Ed25519` are also supported:

```sh
revaulter-cli ssh-agent \
  --server https://revaulter.example.com \
  --request-key "$REVAULTER_REQUEST_KEY" \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label ssh-main \
  --algorithm ES256
```

The agent prints an `SSH_AUTH_SOCK` export line. Run that line in the shell where you'll use `ssh`:

```sh
export SSH_AUTH_SOCK='/path/printed/by/revaulter.sock'
```

You can also choose a socket path yourself:

```sh
revaulter-cli ssh-agent \
  --server https://revaulter.example.com \
  --request-key "$REVAULTER_REQUEST_KEY" \
  --user-id 00000000-0000-0000-0000-000000000000 \
  --key-label ssh-main \
  --socket "$HOME/.revaulter/ssh-agent.sock"

export SSH_AUTH_SOCK="$HOME/.revaulter/ssh-agent.sock"
```

## 4. Add the public key to `authorized_keys`

With `SSH_AUTH_SOCK` pointing at the Revaulter agent, export the public key:

```sh
ssh-add -L
```

Copy the printed public key line into the target account's `~/.ssh/authorized_keys` on the SSH server.

## 5. Connect using the Revaulter agent

After the public key is installed on the server, connect as usual from a shell that has `SSH_AUTH_SOCK` set:

```sh
ssh user@prod.example.com
```

You can also make OpenSSH use the Revaulter socket for a single connection:

```sh
# If your OpenSSH version does not support `IdentityFile=none`, use `IdentityFile=/dev/null` instead:
ssh \
  -o IdentityAgent="$SSH_AUTH_SOCK" \
  -o IdentityFile=none \
  -o IdentitiesOnly=no \
  user@prod.example.com
```

You can also configure this per host in `~/.ssh/config`:

```sshconfig
Host prod
    HostName prod.example.com
    User user
    IdentityAgent ~/.revaulter/ssh-agent.sock
    IdentityFile none
    IdentitiesOnly no
```

Then connect with:

```sh
ssh prod
```

Each authentication attempt creates a Revaulter signing request, with a note such as `SSH auth as user` that names the user SSH logs in as. The agent logs the request's verification code, which the web UI shows on the request too. Check that they match, then approve the request in the browser to complete the SSH login.

The agent signs only SSH logins and [git signatures](/examples/signing-git-commits/). If a server you forward the agent to (`ssh -A`) asks it to sign anything else, the agent refuses without sending a request to Revaulter.

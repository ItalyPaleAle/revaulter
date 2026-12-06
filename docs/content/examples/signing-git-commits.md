---
title: "Signing git commits"
weight: 41
---

git can sign commits and tags with an SSH key. With `revaulter-cli ssh-agent`, the private key never leaves the browser, and you approve each signature with your passkey.

## 1. Start the SSH agent

Create and publish a signing key, trust your anchor, and start the agent, as described in steps 1 to 3 of [Authenticate to SSH servers](/examples/authenticate-to-ssh-servers/). You can use the same key for SSH logins and git signatures.

With `SSH_AUTH_SOCK` pointing at the Revaulter agent, save its public key to a file:

```sh
ssh-add -L > ~/.ssh/revaulter-git.pub
```

## 2. Configure git

```sh
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/revaulter-git.pub

# Optional: sign every commit
git config --global commit.gpgsign true
```

git signs through the agent in `SSH_AUTH_SOCK`, so run it in a shell where that points at the Revaulter agent.

## 3. Sign a commit

```sh
git commit -S -m "My signed commit"
```

The request appears in the Revaulter web UI with the note `Git signature`. Check that its verification code matches the one in the agent's log, then approve it to finish the commit.

> Approve a `Git signature` request only when you're signing a commit or tag.

## Verifying signatures

To verify signatures locally, add the key to an allowed signers file:

```sh
echo "you@example.com namespaces=\"git\" $(cat ~/.ssh/revaulter-git.pub)" >> ~/.ssh/allowed_signers
git config --global gpg.ssh.allowedSignersFile ~/.ssh/allowed_signers

git log --show-signature
```

To have GitHub or GitLab show your commits as verified, add the public key to your account as a signing key.

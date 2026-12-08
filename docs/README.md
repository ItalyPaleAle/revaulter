# Revaulter Docs

This folder contains the documentation for Revaulter, which is rendered with Hugo and deployed at [`https://revaulter.italypaleale.me`](https://revaulter.italypaleale.me). The docs are built and served by Vercel, and the [Deploy docs](../.github/workflows/docs.yaml) workflow publishes them when a release tag is pushed.

To publish them at any other time, run that workflow by hand from the Actions tab, on `main` or a tag. Running it on any other branch makes a preview deployment instead.

## Latest version

Each deploy publishes `/latest` with the highest stable version, its `releaseNotesUrl`, and `releaseNotes` if the GitHub tag has a message. Revaulter servers fetch this JSON document to check for updates.

Because servers fetch `/latest` directly rather than from a browser, add a Vercel firewall rule that bypasses challenges for `/latest`.

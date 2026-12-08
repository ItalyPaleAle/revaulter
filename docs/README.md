# Revaulter Docs

This folder contains the documentation for Revaulter, which is built with Hugo and hosted on Vercel at [revaulter.italypaleale.me](https://revaulter.italypaleale.me). Pushing a stable `v*` tag deploys that tag to production through the [Deploy docs](../.github/workflows/docs.yaml) workflow. Prerelease tags such as `v3.1.0-rc.1` can be deployed manually to a non-production environment.

To deploy manually, select `main` in the **Run workflow** menu. Enter the branch or tag to publish in `ref` and the Vercel environment in `environment`. The default is `preview`. You can also enter a custom environment slug. For a manual production deploy, set `ref` to `main` and `environment` to `production`.

## Latest version

Each deploy publishes `/latest` with the highest stable version, a `link` to its release, and `releaseNotes` if the GitHub tag has a message. Revaulter servers fetch this JSON document to check for updates.

Because servers fetch `/latest` directly rather than from a browser, add a Vercel firewall rule that bypasses challenges for `/latest`.

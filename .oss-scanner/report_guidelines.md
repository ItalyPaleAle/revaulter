# How we would like reports written

## Layout and length

- Report one root cause per report. If several handlers, routes, or call sites share the same underlying flaw, list all affected locations in a single report rather than filing duplicates.
- Start the title with the affected package or component followed by the concrete security effect, for example `internal/requestjwt: wildcard subject match accepts tokens from unrelated repositories` or `client/web: stored XSS when rendering request approval note`.
- Keep the narrative before the reproducer under one page, using these sections in order: `Summary`, `Attacker position`, `Configuration`, `Impact`, `Reproduction`, `Root cause`, `Suggested fix`.
- Standard GitHub-flavored Markdown with fenced code blocks for configurations, requests, tests, and output is preferred.

## What every report should state

- The exact commit hash (`git rev-parse HEAD`) against which the issue was verified.
- The attacker's starting position (unauthenticated network client, holder of a `RequestKey` or OIDC token, authenticated user attacking another account, cross-site web page, malicious server facing `revaulter-cli` or `revaulter-edit`, or unprivileged local user on a CLI host).
- Whether the issue reproduces under the default configuration (`config.sample.yaml`); if not, provide the minimal `config.yaml` options required and highlight every non-default setting.
- The public entry point (HTTP route, CLI command/flag, Go API in `pkg/revaulter`, or UI view in `client/web`) and the exact file paths and function names reaching the faulty logic.
- Confirmation that you checked `docs/content/` and existing `*_test.go` / `*.test.ts` files to verify the behavior is not an intentional, documented contract.
- A self-contained offline reproducer verified inside the scanner image: prefer a Go test (`go test -tags unit ...`), a Vitest test (`cd /src/client/web && pnpm run test`), or a short shell/`curl` script against `/src/.bin/revaulter`. For denial-of-service or algorithmic complexity issues, include concrete timing or memory measurements at two input sizes within the server's configured request limits.

## Style

- Use clear, factual prose without alarmist language or speculation; if a further escalation step was not proved by the reproducer, state `not demonstrated`.
- Format package paths, Go types and functions, TypeScript modules, routes, and configuration keys in inline code exactly as written in the repository.
- Use synthetic fixture keys, dummy passwords, and placeholder tokens in examples and logs.
- Use ISO dates (`YYYY-MM-DD`).

# How we would like patches made

Follow `AGENTS.md`, at the root of the repository. It covers code style, database transactions, comments, docs, tests, and commit messages. The rules below only add what is specific to security patches.

## Size and scope of a fix

- Fix the root cause in the package that owns the invariant, and update any sibling call sites sharing the same defect in the same patch.
- When a fix touches wire envelopes, key derivation, anchor signatures, or request validation shared between Go and the browser, keep both sides (`internal/protocolv2`, `internal/mlkem1024p384`, `internal/clientcore`, `internal/clientlib`, and `client/web/src/lib/`) consistent.
- Keep the diff minimal: do not refactor, rename, or reformat unrelated code, and do not add new third-party dependencies unless unavoidable.
- Never include changes under `.oss-scanner/`.

## Code style

- Run `make lint` for Go changes, and `pnpm run check && pnpm run svelte-check` in `client/web` for web client changes.
- If database tables or the backup format change, run `make gen-db`, which needs PostgreSQL (see `threat_model.md` for how to start it).
- Do not mention the vulnerability report, CVEs, or advisories in comments or test names.

## Tests

- Add a focused regression test in the owning Go package or in `client/web/src/lib/*.test.ts`. Confirm that it fails before the fix and passes after it.
- Run `make test`, and `CGO_ENABLED=1 go test -race -tags unit` on the affected packages. Also run them against PostgreSQL when a fix changes `internal/db` or its queries.
- For web client changes, run `make test-client`, then `pnpm run build` in `client/web` before the Go tests, because the server embeds the built client.
- If a fix alters user-facing behavior or a documented security contract, update the corresponding page under `docs/content/` in the same patch.

## Branch and commit message

- Base patches on `main`.
- Write the commit message as `AGENTS.md` describes, with the `fix(sec):` prefix.

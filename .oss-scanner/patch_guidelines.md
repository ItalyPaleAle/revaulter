# How we would like patches made

Follow all repository conventions in `AGENTS.md`. The rules below summarize what every proposed security patch must satisfy.

## Size and scope of a fix

- Fix the root cause in the package that owns the invariant, and update any sibling call sites sharing the same defect in the same patch.
- When a fix touches wire envelopes, key derivation, anchor signatures, or request validation shared between Go and the browser, keep both sides (`internal/protocolv2`, `internal/mlkem1024p384`, `internal/clientcore`, `internal/clientlib`, and `client/web/src/lib/`) consistent.
- Keep the diff minimal: do not refactor, rename, or reformat unrelated code, do not add new third-party dependencies unless unavoidable, and never include changes under `.oss-scanner/`.

## Code style

- **Go (`AGENTS.md`)**:
  - Never declare variables inside `if` conditions (`if err := fn(); err != nil` and `if val, ok := x.(T); ok` are forbidden); always assign variables on a separate line before the `if`.
  - In tests, never invoke functions directly inside error-checking assertions (`require.NoError(t, fn())`, `require.Error(t, fn())`, `require.ErrorIs(t, fn(), target)`, `assert.ErrorContains(...)`); always assign `err := fn()` on its own line first and pass `err`.
  - Run dependent database reads and writes inside a single `db.ExecuteInTransaction` call using the transaction's stores (`tx.AuthStore()`, etc.), and write the corresponding audit row in the same transaction with `s.auditEventTx`. Never invoke actors (`s.actors`, including actor-backed rate limiters, except non-blocking `s.actors.NudgeAuditStream()`) or perform network I/O inside a transaction.
  - Never add `//go:build unit` to `*_test.go` files; that build tag is reserved for non-test helper files.
  - Use camelCase for `slog` attribute keys (for example `slog.String("userId", ...)`).
  - If `internal/config.Config` or any struct it references changes, run `make gen-config` to update `config.sample.yaml`. If database tables or backup metadata change, run `make gen-db`.
  - Format Go code with `gofmt` and run `make lint` (`golangci-lint run -c .golangci.yaml`).
- **JavaScript, TypeScript, and Svelte (`client/web/`)**:
  - Use `pnpm` exclusively (never `npm`).
  - Always use braces `{}` around control-flow bodies, with no single-line `if (cond) return` statements.
  - Run `cd /src/client/web && pnpm run check && pnpm run svelte-check` when modifying frontend files.
- **Comments (all languages)**:
  - Write one sentence per line without wrapping to a maximum line width, and omit trailing periods on single-line comments.
  - Explain intent or invariants rather than restating the code, and do not reference CVEs, advisories, or exploit narratives in code comments or test names.

## Tests

- Add a focused regression test in the owning Go package (`*_test.go`, following the error-assertion style above) or in `client/web/src/lib/*.test.ts` that fails without the fix and passes with it.
- Verify Go changes with `go test -tags unit ./...` and `CGO_ENABLED=1 go test -race -tags unit` on the affected packages, and verify frontend changes with `cd /src/client/web && pnpm run test`. If you change `client/web/`, rebuild `/src/client/web/dist` (`cd /src/client/web && pnpm run build`) before running server embedding tests.
- If a fix alters user-facing behavior or a documented security contract, update the corresponding page under `docs/content/` concisely in the same patch.

## Branch and commit message

- Base patches on `main`.
- Use Conventional Commits in the imperative mood with a lowercase summary and no trailing period, using `fix(sec): <summary>` for security fixes.
- When a commit changes more than one user-facing behavior, list them in the body as a numbered list, one line each, without trailing periods. If a fix introduces a breaking change for users, end the body with a `**Breaking**:` paragraph explaining what breaks and what operators or users must do.

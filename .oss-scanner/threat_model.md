# Threat model: Revaulter

## What this project does and where untrusted input enters

Revaulter (`github.com/italypaleale/revaulter`) is a self-hosted service, CLI suite, Go client library, and Svelte 5 browser client that turns WebAuthn passkeys (using the PRF extension) into end-to-end encryption (E2EE) and signing keys. Scripts and workloads submit encrypt, decrypt, or sign requests to the server (`cmd/revaulter`), the passkey holder approves them in the web UI (`client/web`), and the browser derives keys and performs all cryptographic operations locally. The server acts as an untrusted-for-plaintext relay and stores only wrapped key blobs and opaque encrypted envelopes in SQLite or PostgreSQL, coordinating short-lived state and rate limits across replicas via embedded Francis actors (`internal/actors`).

Key cryptographic invariants (`docs/content/docs/crypto-architecture.md`, `docs/content/docs/post-quantum.md`):
- Each user's 32-byte `primaryKey` and hybrid anchor key pair (ES384 + ML-DSA-87) are generated in the browser and stored on the server only wrapped with AES-256-GCM under a wrapping key derived via HKDF-SHA-256 from the WebAuthn `prfSecret` (and an optional Argon2id-stretched password).
- Account public key bundles are signed by the user's hybrid anchor key so clients verify authenticity and detect server-side key substitution.
- Request and response envelopes are end-to-end encrypted between the CLI/library and the browser using hybrid post-quantum `MLKEM1024-P384` (`internal/mlkem1024p384`, `internal/protocolv2`, and `client/web/src/lib/`).
- Supported user operations are symmetric encrypt/decrypt (`XC20P`, `A256GCM`, `C20P`) and asymmetric signing (`ES256`, `ES384`, `ES512`, `Ed25519`, `Ed25519ph`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`).

Treat all of the following as attacker-controlled entry points:

1. **Unauthenticated HTTP clients reaching public server endpoints (`internal/server/server.go`)**:
   - Discovery and health endpoints: `GET /healthz`, `GET /info`, `GET /info/integrity`.
   - Public signing key downloads: `GET /v2/signing-keys/:filename` (`.jwk`, `.json`, `.pem`, `.pub`).
   - WebAuthn and device login ceremonies: `POST /v2/auth/register/{begin,finish}`, `POST /v2/auth/login/{begin,finish}`, `POST /v2/auth/device/login/{begin,finish}`.
   - Unauthenticated pairing endpoints: `POST /v2/auth/pairing/hello`, `POST /v2/auth/pairing/device-status`.
   - Static web client fallback (`NoRoute` serving embedded `client/web/dist`) and HTTP headers (`Host`, `Origin`, `Referer`, `Cookie`, `X-Forwarded-*`).
2. **Request submitters holding a static `RequestKey`, an OIDC JWT, or a per-request `ResultToken`**:
   - Request submission and polling routes: `POST /v2/request/{encrypt,decrypt,sign}`, `GET /v2/request/{pubkey,signing-pubkey}`, `GET /v2/request/result/:state`.
   - OIDC bearer tokens (`Authorization: Bearer <jwt>` + `X-Revaulter-User` header) validated in `internal/requestjwt` and `internal/server/request_oidc.go`: JWT headers (`kid`, `alg`), claims (`iss`, `aud`, `sub` matched against user-configured `*` wildcard patterns, `exp`, `nbf`, `iat`), and JWKS refresh triggers.
   - Untrusted request metadata (key labels, algorithm identifiers, requester notes, envelope bytes, timeouts) stored in `internal/db`, forwarded to webhook payloads (`internal/server/webhook.go`), and rendered in the browser approval UI (`client/web/src/`).
3. **Authenticated browser users and cross-site web attackers**:
   - Browser API routes (`/v2/api/*` and `/v2/auth/*`) protected by CSRF middleware, session JWTs (`internal/server/session_jwt.go`), `requireReady` signup-finalization checks, re-authentication ceremonies (`routes-reauth.go`), and per-user IP allowlists (`util-ipallowlist.go`).
   - Multi-user isolation: one authenticated user attempting to read, confirm, modify, or delete another user's pending requests, passkey credentials, wrapped keys, pairing sessions, trusted OIDC issuers, published signing keys, or audit events.
4. **Outbound server connections and hostile upstream servers**:
   - User-configured OIDC discovery and JWKS endpoints (`internal/requestjwt`): SSRF against loopback, private, link-local, or cloud-metadata addresses (blocked by default unless `oidcAllowPrivateAddresses: true`), DNS rebinding, redirect handling, and oversized or malformed JWKS responses.
   - Webhook notifications (`webhookUrl`, blocked from private addresses unless `webhookAllowPrivateAddresses: true`), audit log shipping (`auditStreamUrl`), and release version checks (`internal/updatecheck`).
5. **Compromised or malicious Revaulter server / network MITM facing clients**:
   - `cmd/cli` (`revaulter-cli`), `cmd/edit` (`revaulter-edit`), `pkg/revaulter`, `internal/clientcore`, `internal/clientlib`, and `client/web`: verification of hybrid anchor signatures on public key bundles, envelope authenticity/binding, downgrade or algorithm-confusion attacks, and `revaulter-cli check` verification of Sigstore keyless bundles (Fulcio root, Rekor SET, CT log, workflow OIDC identity regex) and required security headers (`internal/integrity`, `internal/server/integrity`).
6. **Local unprivileged users on CLI machines**:
   - `revaulter-cli ssh-agent` (`cmd/cli/cmd/ssh_agent_unix.go`, `ssh_agent_pam_unix.go`): Unix domain socket permissions and UID verification, enforcement that the agent signs only SSH authentication challenges and Git signatures (and PAM authentications with `--allow-pam`), and `--note` bounds.
   - `revaulter-edit` (`cmd/edit/cmd/`): temporary plaintext directory permissions, UID ownership checks, `flock` locking, and atomic encrypted file writes.

Trusted: the operator's `config.yaml` (`secretKey`, `sessionSigningKey`, `trustedProxies`, TLS keys), the backing SQLite/PostgreSQL database, the internal Francis UDP peer port (`francisPeerAddress`, documented as never publicly exposed), and the end user's local browser/OS/authenticator once unaltered web assets are served.

## Components that matter most / least

Most important, in priority order:

1. **Cryptographic protocol and key ceremonies**: `internal/protocolv2`, `internal/mlkem1024p384`, `internal/clientcore`, `internal/clientlib`, and `client/web/src/lib/` (`crypto*.ts`, `key-ceremonies.ts`, `request-execution.ts`, `webauthn.ts`, `cose-extract.ts`, `stored-keys.ts`).
2. **Server authentication, authorization, CSRF, and OIDC validation**: `internal/server` (`middleware-auth.go`, `middlewares.go`, `session_jwt.go`, `routes-auth*.go`, `routes-reauth.go`, `routes-pairing.go`, `routes-request*.go`, `routes-api.go`, `routes-signing-keys.go`, `request_oidc.go`, `static.go`, `webhook.go`) and `internal/requestjwt`.
3. **Web client UI and Content Security Policy**: `client/web/src/` and `internal/server/static.go` / `middlewares.go`. Any script execution in the browser compromises the unlocked in-memory `primaryKey` and plaintext payloads.
4. **Client integrity verification and local security boundaries**: `internal/integrity`, `cmd/cli/cmd/` (`check.go`, `trust.go`, `ssh_agent_unix.go`, `ssh_agent_pam_unix.go`, `operations-v2*.go`), `cmd/edit/cmd/` (`tempdir*.go`, `editor.go`, `file.go`, `open.go`, `write.go`), and `pkg/revaulter`.
5. **Database layer and transaction boundaries**: `internal/db` (SQLite and PostgreSQL queries, `ExecuteInTransaction` atomicity, backup/restore in `cmd/revaulter/backup`).

Lower priority, still in scope: `internal/actors`, `internal/config`, `internal/metrics`, `internal/updatecheck`, `client/lib/mobile`, and `tools/build-manifest`.

Out of scope:
- `tools/e2e-ssh-server` and `tools/gen-config-yaml`
- `internal/server/e2e_routes_testbuild.go` (compiled only with `-tags e2e`, and rejected from release binaries by `scripts/build-binaries.sh`) and `client/web` builds using `--mode e2e`
- `docs/`, `testdata/`, `client/web/e2e/`, and `*_test.go` / `*.test.ts` files

## How to exercise it

The scanner image has the full checkout at `/src`, the prebuilt `revaulter`, `revaulter-cli`, and `revaulter-edit` binaries in `/src/.bin` (on `PATH`), the production web client in `/src/client/web/dist`, PostgreSQL, and every tool and dependency that the commands below need offline.

- **Go unit tests** (`-tags unit` is required):
  ```sh
  make test
  CGO_ENABLED=1 go test -race -tags unit ./internal/server/... ./internal/protocolv2/... ./internal/requestjwt/...
  ```
- **PostgreSQL**: tests use SQLite by default, and those that need PostgreSQL are skipped. Start the server in the image and set these variables to run them, and the server's tests, against PostgreSQL:
  ```sh
  service postgresql start
  export TEST_POSTGRES_DSN="postgres://postgres:postgres@localhost:5432/revaulter_test?sslmode=disable"
  export TEST_DATABASE_DSN="$TEST_POSTGRES_DSN"
  ```
- **Web client unit tests and static checks**:
  ```sh
  make test-client
  make client-lint
  ```
- **Rebuilding the binaries**: the server embeds the web client, so build that first if you changed it (never with `--mode e2e`):
  ```sh
  (cd client/web && pnpm run build)
  CGO_ENABLED=0 go build -o /src/.bin/revaulter ./cmd/revaulter
  CGO_ENABLED=0 go build -o /src/.bin/revaulter-cli ./cmd/cli
  CGO_ENABLED=0 go build -o /src/.bin/revaulter-edit ./cmd/edit
  ```
- **Running a live local server for HTTP/CLI probing**: `baseUrl` must use `localhost` rather than an IP address, because passkeys are registered for its host.
  ```sh
  mkdir -p /tmp/rev-test
  cat > /tmp/rev-test/config.yaml <<'EOF'
  bind: "127.0.0.1"
  port: 18080
  baseUrl: "http://localhost:18080"
  databaseDSN: "/tmp/rev-test/revaulter.db"
  secretKey: "0123456789abcdef0123456789abcdef0123456789abcdef"
  EOF
  REVAULTER_CONFIG=/tmp/rev-test/config.yaml revaulter
  ```
  Then exercise its routes with `curl --path-as-is` or `revaulter-cli --server http://localhost:18080`.

## How you rate severity

Always evaluate findings against documented contracts in `docs/content/` and default settings in `config.sample.yaml`.

- **Critical**:
  - Recovery, leakage, or forgery of `prfSecret`, `primaryKey`, anchor private keys, derived encryption/signing keys, or plaintext payloads by a malicious/compromised server, network attacker, or unauthorized party.
  - Cryptographic verification bypass (anchor-key signature bypass, public-key substitution without detection, hybrid `MLKEM1024-P384` envelope forgery/malleability, or signing-key confusion) in `internal/protocolv2`, `internal/clientcore`, `internal/clientlib`, `pkg/revaulter`, or `client/web`.
  - Stored or reflected XSS, or Content-Security-Policy bypass allowing script execution in `client/web` from untrusted inputs (such as request notes, key labels, display names, OIDC fields, or URL parameters), because page script execution exposes the unlocked `primaryKey` in memory.
  - Pre-auth or cross-user authentication bypass on `/v2/auth/*`, `/v2/api/*`, or `/v2/request/*` (WebAuthn verification bypass, session JWT forgery, pairing takeover, or OIDC JWT issuer/audience/subject/signature validation bypass).
  - SQL injection or remote code execution in the server or CLIs.
- **High**:
  - Cross-account authorization bypass allowing an authenticated user to read, confirm, or mutate another user's requests, credentials, wrapped keys, pairing state, OIDC issuers, signing keys, or audit logs.
  - CSRF bypass on state-changing browser routes (`/v2/api/*`, `/v2/auth/*`).
  - Bypass of default SSRF protections (`oidcAllowPrivateAddresses: false` or `webhookAllowPrivateAddresses: false`) allowing connections to loopback, private, link-local, or cloud metadata IPs (including via redirects, IPv6 transition/mapped encodings, or DNS rebinding).
  - Bypass of `revaulter-cli check` Sigstore signature, workflow identity, manifest hash, or security-header verification.
  - `revaulter-cli ssh-agent` signing payloads outside its documented restrictions (SSH logins and Git signatures, plus PAM authentications only with `--allow-pam`), or allowing unauthorized local UIDs to use the agent socket; `revaulter-edit` exposing plaintext temporary files to other local users.
  - Unauthenticated server crash/panic (escaping recovery or killing background actors) or sustained denial of service from small unauthenticated inputs despite body limits and rate limiters.
- **Medium**:
  - Vulnerabilities requiring non-default operator configuration (state the exact non-default options required).
  - Rate-limiter or IP-allowlist bypass under default `trustedProxies` configuration (for example header spoofing when `trustedProxies` is unset or properly scoped).
  - Non-constant-time comparison of secret tokens/keys, session invalidation gaps on logout/re-auth/credential removal, or missing/forged audit events for security-sensitive actions.
  - Bounded resource amplification by an already-authenticated user or valid `RequestKey` holder.
- **Low**:
  - Minor information disclosure outside secret material and beyond what `/info` and `/v2/signing-keys/:filename` intentionally publish, log injection requiring non-default configuration, or defense-in-depth hardening gaps without a concrete exploit path.

When a finding sits between two severity tiers, choose the lower tier and state what condition would raise it.

## Anything to leave alone

- **Compromised client browser, browser extensions, or endpoint OS**: because cryptography runs in the browser and CLIs run on the user's host, malware or hostile extensions in an already-compromised client runtime are documented limitations (`docs/content/docs/crypto-architecture.md`, `docs/content/advanced/web-client-integrity.md`), not vulnerabilities in Revaulter.
- **First-account bootstrap when `disableSignup` is unset**: on an empty database with `disableSignup` left unset, the first account can register without pre-authentication, after which signup is automatically disabled (`config.sample.yaml`, `README.md`).
- **A compromised server that serves a modified web client**: a server, or a proxy in front of it, that replaces the web client's files can steal keys and plaintext in the browser. This is a documented limitation, and `revaulter-cli check` only detects it when it runs: it can't tell whether browsers get different files, and it accepts an older signed release with a warning unless `--min-version` is set (`docs/content/advanced/web-client-integrity.md`). Attacks by a compromised server are in scope when the web client is genuine, or when they target the CLIs or the Go library.
- **Requests forged by the server**: a compromised server can create requests and choose the note, client IP, and OIDC claims shown with them. Users are expected to approve a request only if its verification code matches the one shown by the requester (`docs/content/docs/crypto-architecture.md`).
- **Trust on first use of the anchor**: when no anchor is pinned, the CLIs pin the one that the server presents after the user confirms its fingerprint, or without asking with `revaulter-cli trust --yes` (`docs/content/cli/revaulter-cli.md`). Report ways to pin an anchor without that confirmation, or to replace or bypass one that is already pinned.
- **Reuse of an OIDC token until it expires**: the server records the `jti` claim in the audit log and does not enforce single use. The token only lets its holder ask for an approval (`docs/content/docs/oidc-authentication.md`).
- **Operator and user opt-ins**: reaching private IPs when `oidcAllowPrivateAddresses: true` or `webhookAllowPrivateAddresses: true`, trusting `X-Forwarded-*` from ranges explicitly configured in `trustedProxies`, and passing `--insecure`, `--no-trust-store`, or `--allow-pam` to the CLIs are documented choices. Only report bypasses of the default protections or of the configured CIDR/origin boundaries.
- **`auditStreamUrl` pointing at a private address**: it is set by the operator and can be an internal address without any opt-in, and redirects are never followed (`docs/content/advanced/audit-events.md`).
- **Development builds reporting `hasIntegrity: false`**: unsigned local/PR builds intentionally omit the embedded cosign web-client manifest, and `revaulter-cli check` intentionally fails on them (`docs/content/advanced/web-client-integrity.md`).
- **Fail-open behavior of some rate limiters during internal actor errors**: the limiters for authentication and for the delivery of wrapped keys use `actors.WithFailClosed()`, whereas the others fail open if the actor subsystem errors. Only report an externally triggerable bypass against a healthy server.
- **E2E-only test hooks**: `internal/server/e2e_routes_testbuild.go` (`-tags e2e`), `--mode e2e` reduced Argon2id cost in `client/web`, and `tools/e2e-ssh-server` never ship in production binaries (`scripts/build-binaries.sh` enforces this).

package verifier

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/italypaleale/revaulter/internal/integrity"
	"github.com/italypaleale/revaulter/internal/webclient"
)

// Options controls a single run of Check
type Options struct {
	// Server is the Revaulter base URL (trailing slash optional, trimmed by Check)
	Server string

	// HTTPClient is the client used for all requests to Server
	// Callers typically build one via NewHTTPClient
	// nil defaults to http.DefaultClient
	HTTPClient *http.Client

	// NoRekorFallback disables the live Rekor lookup
	// The inline bundle must verify standalone
	NoRekorFallback bool

	// RepoURL overrides the identity-policy repo URL
	// Leave empty to fall back to buildinfo.RepoURL (the default for CLI callers built with ldflags)
	RepoURL string

	// SigningRefPattern overrides the identity-policy ref regex fragment
	// Leave empty to fall back to buildinfo.SigningRefPattern
	SigningRefPattern string

	// Logger is optional
	// Nil silences per-file debug output
	Logger *slog.Logger
}

// InfoResponse mirrors the JSON returned by GET /info
type InfoResponse struct {
	Product      string `json:"product"`
	APIVersion   int    `json:"apiVersion"`
	Version      string `json:"version"`
	Commit       string `json:"commit"`
	BuildDate    string `json:"buildDate"`
	HasIntegrity bool   `json:"hasIntegrity"`
}

// SignatureIdentity is the verified signer's identity, as extracted from the cosign cert
type SignatureIdentity struct {
	Subject string
	Issuer  string
}

// Mismatch describes a file whose served content or headers diverge from what the signed manifest and the server's code define
type Mismatch struct {
	// Path of the file relative to the server's root, or "/" for the root page
	Path string
	// One of "size", "sha256", or "header"
	Reason string
	// Header is the name of the response header, when Reason is "header"
	Header string
	// Expected value
	// When Reason is "header", it's already formatted for display: a quoted value, or a description of the accepted values
	Expected string
	// Actual value
	Actual string
}

// String returns a human-readable mismatch description
func (m Mismatch) String() string {
	switch m.Reason {
	case "size":
		return fmt.Sprintf("%s: size mismatch (manifest=%s, actual=%s)", m.Path, m.Expected, m.Actual)
	case "sha256":
		return fmt.Sprintf("%s: sha256 mismatch (manifest=%s, actual=%s)", m.Path, m.Expected, m.Actual)
	case "header":
		return fmt.Sprintf("%s: unexpected %s header %q (expected %s)", m.Path, m.Header, m.Actual, m.Expected)
	default:
		return fmt.Sprintf("%s: %s mismatch (manifest=%s, actual=%s)", m.Path, m.Reason, m.Expected, m.Actual)
	}
}

// Result is the structured outcome of a successful end-to-end verification
// A non-empty Mismatches slice indicates the signature and manifest verified, but the server is
// currently serving altered files — callers decide whether to treat that as an error
type Result struct {
	Info       InfoResponse
	Manifest   integrity.Manifest
	Identity   SignatureIdentity
	UsedRekor  bool
	FileCount  int
	Mismatches []Mismatch
}

// integrityResponse mirrors the JSON returned by GET /info/integrity
type integrityResponse struct {
	Manifest string          `json:"manifest"`
	Bundle   json.RawMessage `json:"bundle"`
}

// Check runs the full end-to-end verification flow against opts.Server
// It returns an error only for operational/cryptographic failures
// A signed manifest whose files merely diverge from what the server is currently serving is reported via Result.Mismatches with a nil error
// Files are compared with the manifest, and so is the root page, which browsers load instead of /index.html
// The security headers of each response are compared with the ones the server sends (see the webclient package)
func Check(ctx context.Context, opts Options) (*Result, error) {
	server := strings.TrimSuffix(opts.Server, "/")
	if server == "" {
		return nil, errors.New("server is required")
	}
	client := opts.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	log := opts.Logger
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	// Step 1: fetch /info
	info, err := fetchInfo(ctx, client, server)
	if err != nil {
		return nil, fmt.Errorf("fetch /info: %w", err)
	}
	if !info.HasIntegrity {
		return nil, ErrNoIntegrity
	}
	log.Info("Server info",
		slog.String("version", info.Version),
		slog.String("commit", info.Commit),
		slog.String("buildDate", info.BuildDate),
	)

	// Step 2: fetch /info/integrity
	artifacts, err := fetchIntegrity(ctx, client, server)
	if err != nil {
		return nil, fmt.Errorf("fetch /info/integrity: %w", err)
	}
	manifestBytes := []byte(artifacts.Manifest)

	// Step 3: verify the cosign keyless signature
	// Primary path: verify the inline bundle offline against embedded trust roots
	// Fallback (unless NoRekorFallback): if the inline bundle fails, query Rekor by manifest hash
	// and reconstruct a bundle from the log entry
	policy := integrity.Policy{
		RepoURL:           opts.RepoURL,
		SigningRefPattern: opts.SigningRefPattern,
	}
	usedRekor := false
	vr, primaryErr := integrity.VerifyBundleWithPolicy(manifestBytes, artifacts.Bundle, policy)
	switch {
	case primaryErr == nil:
		// Primary succeeded
	case opts.NoRekorFallback:
		return nil, fmt.Errorf("signature verification failed: %w", primaryErr)
	default:
		log.Warn("Inline bundle verification failed, falling back to live Rekor query",
			slog.String("error", primaryErr.Error()),
		)
		fbResult, fbErr := integrity.VerifyViaRekorWithPolicy(ctx, manifestBytes, "", policy)
		if fbErr != nil {
			return nil, fmt.Errorf("signature verification failed: primary=%s - rekor fallback=%w", primaryErr.Error(), fbErr)
		}
		vr = fbResult
		usedRekor = true
	}

	var identity SignatureIdentity
	if vr != nil && vr.Signature != nil && vr.Signature.Certificate != nil {
		identity = SignatureIdentity{
			Subject: vr.Signature.Certificate.SubjectAlternativeName,
			Issuer:  vr.Signature.Certificate.Issuer,
		}
		log.Info("Signature verified",
			slog.String("subject", identity.Subject),
			slog.String("issuer", identity.Issuer),
		)
	}

	// Step 4: parse the manifest and assert downgrade protection
	manifest, err := integrity.Parse(manifestBytes)
	if err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	if manifest.Version != info.Version {
		return nil, fmt.Errorf("manifest version %q does not match /info version %q (possible downgrade)", manifest.Version, info.Version)
	}
	if manifest.Commit != info.Commit {
		return nil, fmt.Errorf("manifest commit %q does not match /info commit %q (possible downgrade)", manifest.Commit, info.Commit)
	}

	// Step 5: fetch each file and the root page, hash them, and check their headers
	mismatches, err := verifyManifestFiles(ctx, client, log, server, manifest)
	if err != nil {
		return nil, err
	}

	return &Result{
		Info: InfoResponse{
			Product:      info.Product,
			APIVersion:   info.APIVersion,
			Version:      info.Version,
			Commit:       info.Commit,
			BuildDate:    info.BuildDate,
			HasIntegrity: info.HasIntegrity,
		},
		Manifest:   manifest,
		Identity:   identity,
		UsedRekor:  usedRekor,
		FileCount:  len(manifest.Files),
		Mismatches: mismatches,
	}, nil
}

func fetchInfo(ctx context.Context, client *http.Client, server string) (*InfoResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server+"/info", nil)
	if err != nil {
		return nil, err
	}

	var res InfoResponse
	err = doJSONRequest(client, req, &res)
	if err != nil {
		return nil, err
	}

	if res.APIVersion != 2 {
		return nil, fmt.Errorf("%w %d (expected 2)", ErrUnexpectedAPIVer, res.APIVersion)
	}

	return &res, nil
}

func fetchIntegrity(ctx context.Context, client *http.Client, server string) (*integrityResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server+"/info/integrity", nil)
	if err != nil {
		return nil, err
	}

	var res integrityResponse
	err = doJSONRequest(client, req, &res)
	if err != nil {
		return nil, err
	}
	if res.Manifest == "" {
		return nil, errors.New("server returned an empty manifest")
	}

	// An empty bundle is tolerated here — the Rekor fallback can still verify
	// by looking up the manifest digest directly in the transparency log
	return &res, nil
}

// verifyManifestFiles downloads each file listed in the manifest, hashes it, and compares it and its headers against the manifest entry
// It also checks the root page against the index.html entry, since that's what browsers load
// It returns the mismatch list (empty on success) plus any operational error
func verifyManifestFiles(ctx context.Context, client *http.Client, log *slog.Logger, server string, manifest integrity.Manifest) ([]Mismatch, error) {
	var (
		mismatches []Mismatch
		index      *integrity.FileEntry
	)
	for i, f := range manifest.Files {
		err := ctx.Err()
		if err != nil {
			return nil, err
		}

		if f.Path == "index.html" {
			index = &manifest.Files[i]
		}

		found, err := verifyServedFile(ctx, client, log, server, f.Path, f)
		if err != nil {
			return nil, err
		}
		mismatches = append(mismatches, found...)
	}

	// Browsers load the app from "/", not "/index.html", so a server or proxy that cloaks by path could serve different content at each one
	if index == nil {
		return nil, errors.New("manifest has no entry for index.html")
	}
	found, err := verifyServedFile(ctx, client, log, server, "/", *index)
	if err != nil {
		return nil, err
	}
	mismatches = append(mismatches, found...)

	return mismatches, nil
}

// verifyServedFile fetches urlPath from the server and compares its content and headers with the manifest entry
// urlPath is the entry's path, or "/" for the root page
func verifyServedFile(ctx context.Context, client *http.Client, log *slog.Logger, server string, urlPath string, f integrity.FileEntry) ([]Mismatch, error) {
	fullURL := server + "/" + strings.TrimPrefix(urlPath, "/")
	gotSha, gotSize, header, err := fetchRemoteFile(ctx, client, fullURL)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", urlPath, err)
	}

	var mismatches []Mismatch
	switch {
	case gotSize != f.Size:
		mismatches = append(mismatches, Mismatch{
			Path:     urlPath,
			Reason:   "size",
			Expected: strconv.FormatInt(f.Size, 10),
			Actual:   strconv.FormatInt(gotSize, 10),
		})
	case gotSha != f.Sha256:
		mismatches = append(mismatches, Mismatch{
			Path:     urlPath,
			Reason:   "sha256",
			Expected: f.Sha256,
			Actual:   gotSha,
		})
	}

	// Header rules depend on the file, so the root page gets the rules of index.html
	mismatches = append(mismatches, checkHeaders(urlPath, f.Path, header)...)

	if len(mismatches) == 0 {
		log.Debug("ok", slog.String("path", urlPath))
	}

	return mismatches, nil
}

// checkHeaders compares the security headers of the response for a file with the ones the server sends
// displayPath is used in the mismatches, and entryPath (the file's path in the manifest) selects the rules
// Headers that legitimately vary, such as Date or ETag, aren't checked
func checkHeaders(displayPath string, entryPath string, header http.Header) []Mismatch {
	var mismatches []Mismatch
	add := func(name string, expected string) {
		mismatches = append(mismatches, Mismatch{
			Path:     displayPath,
			Reason:   "header",
			Header:   name,
			Expected: expected,
			Actual:   headerValue(header, name),
		})
	}

	// Validate some security headers in responses
	if !strings.EqualFold(headerValue(header, "X-Content-Type-Options"), webclient.ContentTypeOptions) {
		add("X-Content-Type-Options", strconv.Quote(webclient.ContentTypeOptions))
	}
	if !strings.EqualFold(headerValue(header, "Referrer-Policy"), webclient.ReferrerPolicy) {
		add("Referrer-Policy", strconv.Quote(webclient.ReferrerPolicy))
	}
	if !strings.EqualFold(headerValue(header, "Cross-Origin-Resource-Policy"), webclient.CrossOriginResourcePolicy) {
		add("Cross-Origin-Resource-Policy", strconv.Quote(webclient.CrossOriginResourcePolicy))
	}

	mediaType, params, _ := mime.ParseMediaType(headerValue(header, "Content-Type"))
	if webclient.IsHTMLPage(entryPath) {
		// A page without its policy, or one that can be framed, loses the protections against injected content and clickjacking
		if headerValue(header, "Content-Security-Policy") != webclient.ContentSecurityPolicy {
			add("Content-Security-Policy", strconv.Quote(webclient.ContentSecurityPolicy))
		}
		if !strings.EqualFold(headerValue(header, "X-Frame-Options"), webclient.FrameOptions) {
			add("X-Frame-Options", strconv.Quote(webclient.FrameOptions))
		}
		if !strings.EqualFold(headerValue(header, "Cross-Origin-Opener-Policy"), webclient.CrossOriginOpenerPolicy) {
			add("Cross-Origin-Opener-Policy", strconv.Quote(webclient.CrossOriginOpenerPolicy))
		}
		if mediaType != "text/html" || !strings.EqualFold(params["charset"], "utf-8") {
			add("Content-Type", strconv.Quote("text/html; charset=utf-8"))
		}
	} else if mediaType == "" || mediaType == "text/html" || mediaType == "application/xhtml+xml" {
		// Only HTML pages get a Content-Security-Policy, so another file served as a page would run without one
		add("Content-Type", "a type that isn't an HTML page")
	}

	// Files without a content hash in their name can change in place, so browsers must revalidate them before reusing a stored copy
	// Otherwise a tampered copy served during a compromise would stay in browsers after the server is restored
	if !webclient.IsHashedAsset(entryPath) && !requiresRevalidation(headerValue(header, "Cache-Control")) {
		add("Cache-Control", "no-cache or no-store")
	}

	return mismatches
}

// headerValue returns all values of a response header joined by ", "
func headerValue(header http.Header, name string) string {
	return strings.Join(header.Values(name), ", ")
}

// requiresRevalidation reports whether a Cache-Control value keeps browsers from reusing a stored response without asking the server
func requiresRevalidation(cacheControl string) bool {
	for directive := range strings.SplitSeq(cacheControl, ",") {
		directive = strings.ToLower(strings.TrimSpace(directive))
		if directive == "no-cache" || directive == "no-store" {
			return true
		}
	}

	return false
}

// fetchRemoteFile downloads fullURL and returns the SHA-256 and size of the body, and the response headers
// Bodies larger than maxDocumentSize are rejected
func fetchRemoteFile(ctx context.Context, client *http.Client, fullURL string) (sha string, size int64, header http.Header, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return "", 0, nil, err
	}

	// #nosec G704 -- redirects are disabled on the client and req targets are built from the already parsed server URL used to create the verifier client
	res, err := client.Do(req)
	if err != nil {
		return "", 0, nil, err
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return "", 0, nil, fmt.Errorf("unexpected status %d", res.StatusCode)
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(res.Body, maxDocumentSize+1))
	if err != nil {
		return "", 0, nil, err
	}
	if n > maxDocumentSize {
		return "", 0, nil, ErrDocumentTooLarge
	}

	return hex.EncodeToString(h.Sum(nil)), n, res.Header, nil
}

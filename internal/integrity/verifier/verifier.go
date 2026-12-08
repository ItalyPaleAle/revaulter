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

	// HTTPClient is used for requests to Server (typically from NewHTTPClient, defaulting to http.DefaultClient)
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

	// Logger receives debug and info logs when non-nil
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

// Mismatch describes a served file whose content or security headers do not match expectations
type Mismatch struct {
	// Path of the file relative to the server's root, or "/" for the root page
	Path string
	// One of "size", "sha256", or "header"
	Reason string
	// Header is the name of the response header, when Reason is "header"
	Header string
	// Pre-formatted for display when Reason is "header"
	Expected string
	Actual   string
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

// Check verifies opts.Server's signed integrity manifest, served files (including "/"), and response security headers
// Operational or signature failures return an error, while file or header mismatches are returned in Result.Mismatches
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

// verifyManifestFiles checks every manifest file and "/" against the manifest and expected security headers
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

	// Also verify "/" against index.html so a server or proxy cannot cloak the root page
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

// verifyServedFile fetches urlPath (the manifest path or "/") and checks its size, SHA-256, and headers against f
func verifyServedFile(ctx context.Context, client *http.Client, log *slog.Logger, server string, urlPath string, f integrity.FileEntry) ([]Mismatch, error) {
	fullURL := server + "/" + strings.TrimPrefix(urlPath, "/")
	body, header, err := fetchRemoteFile(ctx, client, fullURL)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", urlPath, err)
	}
	sum := sha256.Sum256(body)
	gotSha := hex.EncodeToString(sum[:])
	gotSize := int64(len(body))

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
	mismatches = append(mismatches, checkHeaders(urlPath, f.Path, header, body)...)

	if len(mismatches) == 0 {
		log.Debug("ok", slog.String("path", urlPath))
	}

	return mismatches, nil
}

// checkHeaders checks response security headers using rules for entryPath, reporting mismatches under displayPath
func checkHeaders(displayPath string, entryPath string, header http.Header, body []byte) []Mismatch {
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
		// Derive the expected CSP from the served body
		// Tampered HTML is caught by the size/sha256 check above
		csp := webclient.ContentSecurityPolicy(body)
		if headerValue(header, "Content-Security-Policy") != csp {
			add("Content-Security-Policy", strconv.Quote(csp))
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
		// Non-HTML assets lack CSP headers, so reject responses served with an HTML or missing Content-Type
		add("Content-Type", "a type that isn't an HTML page")
	}

	// Unhashed files must require revalidation so a compromised response cannot persist in browser caches
	if !webclient.IsHashedAsset(entryPath) && !requiresRevalidation(headerValue(header, "Cache-Control")) {
		add("Cache-Control", "no-cache or no-store")
	}

	return mismatches
}

func headerValue(header http.Header, name string) string {
	return strings.Join(header.Values(name), ", ")
}

// requiresRevalidation reports whether cacheControl contains a standalone no-cache or no-store directive
func requiresRevalidation(cacheControl string) bool {
	for directive := range strings.SplitSeq(cacheControl, ",") {
		directive = strings.ToLower(strings.TrimSpace(directive))
		if directive == "no-cache" || directive == "no-store" {
			return true
		}
	}

	return false
}

func fetchRemoteFile(ctx context.Context, client *http.Client, fullURL string) (body []byte, header http.Header, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, nil, err
	}

	// #nosec G704 -- redirects are disabled on the client and req targets are built from the already parsed server URL used to create the verifier client
	res, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()

	if res.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("unexpected status %d", res.StatusCode)
	}

	body, err = io.ReadAll(io.LimitReader(res.Body, maxDocumentSize+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > maxDocumentSize {
		return nil, nil, ErrDocumentTooLarge
	}

	return body, res.Header, nil
}

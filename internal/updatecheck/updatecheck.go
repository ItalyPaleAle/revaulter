// Package updatecheck checks for newer Revaulter releases
package updatecheck

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/italypaleale/revaulter/internal/buildinfo"
)

const (
	fetchTimeout    = 30 * time.Second
	maxResponseSize = 256 << 10
)

// Prerelease identifiers treated as development builds rather than releases
var devPrereleases = []string{"dev", "canary", "edge", "nightly", "snapshot"}

// Canonical normalizes version to canonical semver (adding a leading "v" if missing), or returns "" if invalid
func Canonical(version string) string {
	if version == "" {
		return ""
	}
	if !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	if !semver.IsValid(version) {
		return ""
	}

	return semver.Canonical(version)
}

// IsRelease reports whether version is a release or release candidate/beta rather than a dev build
func IsRelease(version string) bool {
	v := Canonical(version)
	if v == "" {
		return false
	}

	prerelease := strings.TrimPrefix(semver.Prerelease(v), "-")
	if prerelease == "" {
		return true
	}
	kind, _, _ := strings.Cut(prerelease, ".")
	return !slices.Contains(devPrereleases, strings.ToLower(kind))
}

// IsNewer reports whether latest is a higher semver than current
func IsNewer(current string, latest string) bool {
	c := Canonical(current)
	l := Canonical(latest)
	if c == "" || l == "" {
		return false
	}

	return semver.Compare(l, c) > 0
}

// Fetcher retrieves the latest Revaulter release metadata
type Fetcher struct {
	URL    string
	Client *http.Client
}

// NewFetcher returns a Fetcher configured with buildinfo.LatestVersionURL
func NewFetcher() *Fetcher {
	var transport *http.Transport
	baseTransport, ok := http.DefaultTransport.(*http.Transport)
	if ok {
		transport = baseTransport.Clone()
	} else {
		transport = &http.Transport{}
	}
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS13,
		}
	} else {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
		if transport.TLSClientConfig.MinVersion < tls.VersionTLS13 {
			transport.TLSClientConfig.MinVersion = tls.VersionTLS13
		}
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   fetchTimeout,
	}

	return &Fetcher{
		URL:    buildinfo.LatestVersionURL,
		Client: client,
	}
}

// Release describes the latest published Revaulter release
type Release struct {
	Version      string
	ReleaseNotes string
	Link         string
}

type latestVersionDocument struct {
	Version      string `json:"version"`
	ReleaseNotes string `json:"releaseNotes"`
	Link         string `json:"link"`
}

// LatestRelease fetches the latest release metadata without sending any server-identifying information
func (f *Fetcher) LatestRelease(parentCtx context.Context) (Release, error) {
	ctx, cancel := context.WithTimeout(parentCtx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		return Release{}, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Revaulter update checker 1.0")

	client := f.Client
	if client == nil {
		client = http.DefaultClient
	}
	res, err := client.Do(req)
	if err != nil {
		return Release{}, fmt.Errorf("failed to fetch the latest version: %w", err)
	}
	defer func() {
		// Drain the body so the connection can be reused
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, maxResponseSize))
		_ = res.Body.Close()
	}()

	if res.StatusCode != http.StatusOK {
		return Release{}, fmt.Errorf("failed to fetch the latest version: response has status code %d", res.StatusCode)
	}

	var doc latestVersionDocument
	err = json.NewDecoder(io.LimitReader(res.Body, maxResponseSize)).Decode(&doc)
	if err != nil {
		return Release{}, fmt.Errorf("failed to parse the latest version document: %w", err)
	}

	version := Canonical(doc.Version)
	if version == "" {
		return Release{}, errors.New("the latest version document doesn't contain a valid version")
	}

	return Release{
		Version:      version,
		ReleaseNotes: strings.TrimSpace(doc.ReleaseNotes),
		Link:         strings.TrimSpace(doc.Link),
	}, nil
}

package server

import (
	"log/slog"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/italypaleale/revaulter/internal/buildinfo"
	serverintegrity "github.com/italypaleale/revaulter/internal/server/integrity"
	"github.com/italypaleale/revaulter/internal/updatecheck"
	"github.com/italypaleale/revaulter/internal/utils/logging"
)

// RouteHealthzHandler is the handler for the GET /healthz request as a http.Handler.
// It can be used to ping the server and ensure everything is working.
func (s *Server) RouteHealthzHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

type v2InfoResponse struct {
	Product         string `json:"product"`
	APIVersion      int    `json:"apiVersion"`
	Version         string `json:"version,omitempty"`
	Commit          string `json:"commit,omitempty"`
	BuildDate       string `json:"buildDate,omitempty"`
	HasIntegrity    bool   `json:"hasIntegrity"`
	SignupAllowed   bool   `json:"signupAllowed"`
	LatestVersion   string `json:"latestVersion,omitempty"`
	UpdateAvailable bool   `json:"updateAvailable"`
}

// RouteInfoHandler is the handler for the GET /info request
func (s *Server) RouteInfoHandler(c *gin.Context) {
	// The web UI uses this to hide the link to create an account
	// A failed check reports false instead of failing the response, because clients also use this endpoint to discover the server
	signupAllowed, err := s.isSignupAllowed(c.Request.Context())
	if err != nil {
		logging.LogFromContext(c.Request.Context()).WarnContext(c.Request.Context(), "Failed to check whether account creation is allowed",
			slog.Any("error", err),
		)
		signupAllowed = false
	}

	latestVersion := s.latestVersion.Get(c.Request.Context())

	c.JSON(http.StatusOK, v2InfoResponse{
		Product:       "revaulter",
		APIVersion:    2,
		Version:       buildinfo.AppVersion,
		Commit:        buildinfo.CommitHash,
		BuildDate:     buildinfo.BuildDate,
		HasIntegrity:  serverintegrity.HasManifest(),
		SignupAllowed: signupAllowed,

		LatestVersion:   latestVersion,
		UpdateAvailable: updatecheck.IsNewer(buildinfo.AppVersion, latestVersion),
	})
}

type v2LatestVersionResponse struct {
	LatestVersion   string `json:"latestVersion,omitempty"`
	ReleaseNotes    string `json:"releaseNotes,omitempty"`
	ReleaseNotesURL string `json:"releaseNotesUrl,omitempty"`
	UpdateAvailable bool   `json:"updateAvailable"`
}

// RouteV2APILatestVersion is the handler for the GET /v2/api/latest-version request
// Release notes are served on this authenticated endpoint rather than GET /info to keep /info small
func (s *Server) RouteV2APILatestVersion(c *gin.Context) {
	res, err := s.actors.LatestVersion(c.Request.Context())
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	c.JSON(http.StatusOK, v2LatestVersionResponse{
		LatestVersion:   res.LatestVersion,
		ReleaseNotes:    res.ReleaseNotes,
		ReleaseNotesURL: res.ReleaseNotesURL,
		UpdateAvailable: updatecheck.IsNewer(buildinfo.AppVersion, res.LatestVersion),
	})
}

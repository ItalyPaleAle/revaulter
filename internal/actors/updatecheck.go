package actors

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/italypaleale/francis/actor"

	"github.com/italypaleale/revaulter/internal/buildinfo"
	"github.com/italypaleale/revaulter/internal/updatecheck"
)

const (
	actorTypeUpdateCheck = "revaulter.updatecheck"
	updateCheckAlarm     = "check"
	updateCheckMethodGet = "get"

	updateCheckInterval    = 24 * time.Hour
	updateCheckIntervalISO = "PT24H"
)

// LatestVersionFetcher fetches the latest Revaulter release
type LatestVersionFetcher func(ctx context.Context) (updatecheck.Release, error)

// UpdateCheckResult holds the result of the last successful update check
type UpdateCheckResult struct {
	// Empty until a check succeeds
	LatestVersion   string
	ReleaseNotes    string
	ReleaseNotesURL string
	CheckedAt       time.Time
}

type updateCheckState struct {
	LatestVersion   string
	ReleaseNotes    string
	ReleaseNotesURL string
	CheckedAt       time.Time
	// Highest version already logged as a warning, so each release is logged once
	LoggedVersion string
}

// updateCheckActor periodically checks for new Revaulter releases and caches the result
type updateCheckActor struct {
	host   *Host
	log    *slog.Logger
	client actor.Client[updateCheckState]
}

func (h *Host) newUpdateCheckActor(actorID string, service *actor.Service) actor.Actor {
	return &updateCheckActor{
		host: h,
		log:  h.log.With(slog.String("actorType", actorTypeUpdateCheck)),
		client: wrapActorClient(
			actorTypeUpdateCheck, actorID,
			actor.NewActorClient[updateCheckState](actorTypeUpdateCheck, actorID, service),
		),
	}
}

// Bootstrap implements actor.ActorBootstrapper
// Runs on every host startup, so it must be idempotent
func (a *updateCheckActor) Bootstrap(ctx context.Context, _ actor.Envelope) error {
	if a.host.fetchLatestVersion == nil {
		// Clear any persisted alarm and cached state when update checks are disabled
		err := a.client.DeleteAlarm(ctx, updateCheckAlarm)
		if err != nil && !errors.Is(err, actor.ErrAlarmNotFound) {
			return fmt.Errorf("failed to delete update check alarm: %w", err)
		}
		err = a.client.DeleteState(ctx)
		if err != nil && !errors.Is(err, actor.ErrStateNotFound) {
			return fmt.Errorf("failed to delete update check result: %w", err)
		}
		return nil
	}

	// Schedule the next check relative to CheckedAt so restarts don't trigger extra checks
	st, err := a.client.GetState(ctx)
	if err != nil {
		return fmt.Errorf("failed to load update check result: %w", err)
	}
	dueTime := time.Now()
	next := st.CheckedAt.Add(updateCheckInterval)
	if next.After(dueTime) {
		dueTime = next
	}

	err = a.client.SetAlarm(ctx, updateCheckAlarm, actor.AlarmProperties{
		DueTime:  dueTime,
		Interval: updateCheckIntervalISO,
	})
	if err != nil {
		return fmt.Errorf("failed to set update check alarm: %w", err)
	}

	return nil
}

// Peek implements actor.ActorPeek
func (a *updateCheckActor) Peek(ctx context.Context, method string, _ actor.Envelope) (any, error) {
	if method != updateCheckMethodGet {
		return nil, fmt.Errorf("unsupported method '%s'", method)
	}

	st, err := a.client.GetState(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load update check result: %w", err)
	}
	return UpdateCheckResult{
		LatestVersion:   st.LatestVersion,
		ReleaseNotes:    st.ReleaseNotes,
		ReleaseNotesURL: st.ReleaseNotesURL,
		CheckedAt:       st.CheckedAt,
	}, nil
}

// Alarm implements actor.ActorAlarm
func (a *updateCheckActor) Alarm(ctx context.Context, name string, _ actor.Envelope) error {
	if name != updateCheckAlarm {
		a.log.WarnContext(ctx, "Ignoring unknown alarm", slog.String("alarm", name))
		return nil
	}

	if a.host.fetchLatestVersion == nil {
		// Update checks were disabled after the alarm was set
		err := a.client.DeleteAlarm(ctx, updateCheckAlarm)
		if err != nil && !errors.Is(err, actor.ErrAlarmNotFound) {
			a.log.WarnContext(ctx, "Failed to delete update check alarm", slog.Any("error", err))
		}
		return nil
	}

	// Log and return nil on failure so the recurring alarm stays scheduled and any cached result is preserved
	release, err := a.host.fetchLatestVersion(ctx)
	if err != nil {
		a.log.WarnContext(ctx, "Failed to check for new versions of Revaulter", slog.Any("error", err))
		return nil
	}

	st, err := a.client.GetState(ctx)
	if err != nil {
		a.log.WarnContext(ctx, "Failed to load update check result", slog.Any("error", err))
		return nil
	}
	latest := release.Version
	st.LatestVersion = latest
	st.ReleaseNotes = release.ReleaseNotes
	st.ReleaseNotesURL = release.ReleaseNotesURL
	st.CheckedAt = time.Now()

	// Persist LoggedVersion before emitting the warning so a failed state write doesn't log duplicates
	current := buildinfo.AppVersion
	logNewVersion := updatecheck.IsNewer(current, latest) &&
		(st.LoggedVersion == "" || updatecheck.IsNewer(st.LoggedVersion, latest))
	if logNewVersion {
		st.LoggedVersion = latest
	}

	err = a.client.SetState(ctx, st, nil)
	if err != nil {
		a.log.WarnContext(ctx, "Failed to save update check result", slog.Any("error", err))
		return nil
	}

	if logNewVersion {
		a.log.WarnContext(ctx, "A new version of Revaulter is available",
			slog.String("currentVersion", updatecheck.Canonical(current)),
			slog.String("latestVersion", latest),
			slog.String("releaseNotes", release.ReleaseNotesURL),
		)
	} else {
		a.log.DebugContext(ctx, "Checked for new versions of Revaulter", slog.String("latestVersion", latest))
	}

	return nil
}

// UpdateChecksEnabled reports whether update checks are enabled
func (h *Host) UpdateChecksEnabled() bool {
	return h.fetchLatestVersion != nil
}

// LatestVersion returns the last successful update check result, or an empty result if disabled or not yet checked
func (h *Host) LatestVersion(ctx context.Context) (UpdateCheckResult, error) {
	if h.fetchLatestVersion == nil {
		return UpdateCheckResult{}, nil
	}

	return peek[UpdateCheckResult](ctx, h, actorTypeUpdateCheck, actor.SingletonActorID, updateCheckMethodGet, nil)
}

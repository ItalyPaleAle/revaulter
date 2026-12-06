package db

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestAuditStoreInsertAndRead(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			store := tx.AuditStore()

			actor := "user-1"
			ip := "127.0.0.1"
			ua := "test-agent/1.0"
			reqState := "abc123"

			rec, err := store.Insert(ctx, AuditEventInput{
				EventType:    AuditAuthLoginFinish,
				Outcome:      AuditOutcomeSuccess,
				AuthMethod:   AuditAuthMethodSession,
				ActorUserID:  &actor,
				TargetUserID: &actor,
				RequestState: &reqState,
				ClientIP:     &ip,
				UserAgent:    &ua,
				Metadata:     json.RawMessage(`{"flow":"webauthn"}`),
			})
			require.NoError(t, err)
			require.NotEmpty(t, rec.ID)
			require.Equal(t, AuditAuthLoginFinish, rec.EventType)
			require.Equal(t, AuditOutcomeSuccess, rec.Outcome)
			require.Equal(t, AuditAuthMethodSession, rec.AuthMethod)
			require.NotNil(t, rec.ActorUserID)
			require.Equal(t, actor, *rec.ActorUserID)
			require.NotZero(t, rec.CreatedAt.Unix())

			// Insert a second event for the same actor with different type so filtering can be exercised
			_, err = store.Insert(ctx, AuditEventInput{
				EventType:   AuditAuthRequestKeyRegen,
				Outcome:     AuditOutcomeSuccess,
				AuthMethod:  AuditAuthMethodSession,
				ActorUserID: &actor,
			})
			require.NoError(t, err)

			// And one for a different actor — must not surface in the first actor's list
			other := "user-2"
			_, err = store.Insert(ctx, AuditEventInput{
				EventType:   AuditAuthLogout,
				Outcome:     AuditOutcomeSuccess,
				AuthMethod:  AuditAuthMethodSession,
				ActorUserID: &other,
			})
			require.NoError(t, err)

			list, cursor, err := store.List(ctx, AuditFilter{UserID: actor}, 10, "")
			require.NoError(t, err)
			require.Len(t, list, 2)
			require.Empty(t, cursor)
			// Newest first
			require.Equal(t, AuditAuthRequestKeyRegen, list[0].EventType)
			require.Equal(t, AuditAuthLoginFinish, list[1].EventType)

			// Verify nullable round-trip — second event has no IP / UA / target / request state
			require.Nil(t, list[0].ClientIP)
			require.Nil(t, list[0].UserAgent)
			require.Nil(t, list[0].TargetUserID)
			require.Nil(t, list[0].RequestState)
			// Default metadata is "{}"
			require.JSONEq(t, "{}", string(list[0].Metadata))

			// First event preserves what we wrote
			require.NotNil(t, list[1].ClientIP)
			require.Equal(t, ip, *list[1].ClientIP)
			require.JSONEq(t, `{"flow":"webauthn"}`, string(list[1].Metadata))

			// Filter by event type
			filtered, _, err := store.List(ctx, AuditFilter{UserID: actor, EventTypes: []EventType{AuditAuthLoginFinish}}, 10, "")
			require.NoError(t, err)
			require.Len(t, filtered, 1)
			require.Equal(t, AuditAuthLoginFinish, filtered[0].EventType)

			// Filter by several event types, which matches events of any of them
			filtered, _, err = store.List(ctx, AuditFilter{UserID: actor, EventTypes: []EventType{AuditAuthLoginFinish, AuditAuthRequestKeyRegen}}, 10, "")
			require.NoError(t, err)
			require.Len(t, filtered, 2)

			// The logout event belongs to the other actor, so only the login matches
			filtered, _, err = store.List(ctx, AuditFilter{UserID: actor, EventTypes: []EventType{AuditAuthLogout, AuditAuthLoginFinish}}, 10, "")
			require.NoError(t, err)
			require.Len(t, filtered, 1)
			require.Equal(t, AuditAuthLoginFinish, filtered[0].EventType)

			// A single invalid event type rejects the whole filter
			_, _, err = store.List(ctx, AuditFilter{UserID: actor, EventTypes: []EventType{AuditAuthLoginFinish, "nope"}}, 10, "")
			require.ErrorIs(t, err, ErrAuditInvalidEventType)

			return nil, nil
		})
	})
}

func TestAuditStoreCursorPagination(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			store := tx.AuditStore()

			actor := "user-paging"
			for range 5 {
				_, err := store.Insert(ctx, AuditEventInput{
					EventType:   AuditAuthLoginFinish,
					Outcome:     AuditOutcomeSuccess,
					AuthMethod:  AuditAuthMethodSession,
					ActorUserID: &actor,
				})
				require.NoError(t, err)
			}

			first, cursor, err := store.List(ctx, AuditFilter{UserID: actor}, 2, "")
			require.NoError(t, err)
			require.Len(t, first, 2)
			require.NotEmpty(t, cursor)

			second, cursor2, err := store.List(ctx, AuditFilter{UserID: actor}, 2, cursor)
			require.NoError(t, err)
			require.Len(t, second, 2)
			require.NotEmpty(t, cursor2)

			third, cursor3, err := store.List(ctx, AuditFilter{UserID: actor}, 2, cursor2)
			require.NoError(t, err)
			require.Len(t, third, 1)
			require.Empty(t, cursor3)

			// IDs across pages should be all distinct
			seen := map[string]struct{}{}
			for _, batch := range [][]AuditEvent{first, second, third} {
				for _, ev := range batch {
					_, dup := seen[ev.ID]
					require.False(t, dup, "duplicate id across pages: %s", ev.ID)
					seen[ev.ID] = struct{}{}
				}
			}
			require.Len(t, seen, 5)

			return nil, nil
		})
	})
}

func TestAuditStoreTimeFilter(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			store := tx.AuditStore()
			actor := "user-time"

			_, err := store.Insert(ctx, AuditEventInput{
				EventType:   AuditRequestCreate,
				Outcome:     AuditOutcomeSuccess,
				AuthMethod:  AuditAuthMethodRequestKey,
				ActorUserID: &actor,
			})
			require.NoError(t, err)

			future := time.Now().Add(1 * time.Hour).Unix()

			// Filter that starts in the future returns nothing
			empty, _, err := store.List(ctx, AuditFilter{UserID: actor, SinceUnix: future}, 10, "")
			require.NoError(t, err)
			require.Empty(t, empty)

			// Filter that ends in the past returns nothing
			past := time.Now().Add(-1 * time.Hour).Unix()
			empty, _, err = store.List(ctx, AuditFilter{UserID: actor, UntilUnix: past}, 10, "")
			require.NoError(t, err)
			require.Empty(t, empty)

			// Filter that brackets now finds the row
			all, _, err := store.List(ctx, AuditFilter{UserID: actor, SinceUnix: past, UntilUnix: future}, 10, "")
			require.NoError(t, err)
			require.Len(t, all, 1)

			return nil, nil
		})
	})
}

func TestAuditStoreValidation(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			store := tx.AuditStore()

			// Invalid event type
			_, err := store.Insert(ctx, AuditEventInput{
				EventType:  "bogus.event",
				Outcome:    AuditOutcomeSuccess,
				AuthMethod: AuditAuthMethodSession,
			})
			require.ErrorIs(t, err, ErrAuditInvalidEventType)

			// Invalid outcome
			_, err = store.Insert(ctx, AuditEventInput{
				EventType:  AuditAuthLogout,
				Outcome:    "bogus",
				AuthMethod: AuditAuthMethodSession,
			})
			require.ErrorIs(t, err, ErrAuditInvalidOutcome)

			// Invalid auth_method
			_, err = store.Insert(ctx, AuditEventInput{
				EventType:  AuditAuthLogout,
				Outcome:    AuditOutcomeSuccess,
				AuthMethod: "bogus",
			})
			require.ErrorIs(t, err, ErrAuditInvalidAuthMethod)

			// Oversize metadata
			oversize := json.RawMessage(`{"x":"` + strings.Repeat("a", 4096) + `"}`)
			_, err = store.Insert(ctx, AuditEventInput{
				EventType:  AuditAuthLogout,
				Outcome:    AuditOutcomeSuccess,
				AuthMethod: AuditAuthMethodSession,
				Metadata:   oversize,
			})
			require.ErrorIs(t, err, ErrAuditMetadataTooLarge)

			// Invalid JSON metadata
			_, err = store.Insert(ctx, AuditEventInput{
				EventType:  AuditAuthLogout,
				Outcome:    AuditOutcomeSuccess,
				AuthMethod: AuditAuthMethodSession,
				Metadata:   json.RawMessage(`not json`),
			})
			require.ErrorIs(t, err, ErrAuditMetadataInvalid)

			// User-agent over the cap is silently trimmed, not rejected
			ua := strings.Repeat("u", auditMaxUserAgentChars+50)
			actor := "user-trim"
			_, err = store.Insert(ctx, AuditEventInput{
				EventType:   AuditAuthLogout,
				Outcome:     AuditOutcomeSuccess,
				AuthMethod:  AuditAuthMethodSession,
				ActorUserID: &actor,
				UserAgent:   &ua,
			})
			require.NoError(t, err)

			got, _, err := store.List(ctx, AuditFilter{UserID: actor}, 1, "")
			require.NoError(t, err)
			require.Len(t, got, 1)
			require.NotNil(t, got[0].UserAgent)
			require.Len(t, *got[0].UserAgent, auditMaxUserAgentChars)

			return nil, nil
		})
	})
}

func TestAuditStorePruneOldRecords(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			store := tx.AuditStore()
			actor := "user-prune"

			// Insert one row, then prune everything older than now+1
			_, err := store.Insert(ctx, AuditEventInput{
				EventType:   AuditAuthLogout,
				Outcome:     AuditOutcomeSuccess,
				AuthMethod:  AuditAuthMethodSession,
				ActorUserID: &actor,
			})
			require.NoError(t, err)

			removed, err := store.PruneBefore(ctx, time.Now().Add(1*time.Minute).Unix())
			require.NoError(t, err)
			require.GreaterOrEqual(t, removed, int64(1))

			got, _, err := store.List(ctx, AuditFilter{UserID: actor}, 10, "")
			require.NoError(t, err)
			require.Empty(t, got)

			return nil, nil
		})
	})
}

func TestAuditStoreListSystemFilter(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			store := tx.AuditStore()

			actor := "user-sys"
			// One session-auth event for a user
			_, err := store.Insert(ctx, AuditEventInput{
				EventType:   AuditAuthLogout,
				Outcome:     AuditOutcomeSuccess,
				AuthMethod:  AuditAuthMethodSession,
				ActorUserID: &actor,
			})
			require.NoError(t, err)
			// One system-driven background event (e.g. request expiry)
			_, err = store.Insert(ctx, AuditEventInput{
				EventType:   AuditRequestExpire,
				Outcome:     AuditOutcomeSuccess,
				AuthMethod:  AuditAuthMethodSystem,
				ActorUserID: &actor,
			})
			require.NoError(t, err)

			// Empty filter returns both
			all, _, err := store.List(ctx, AuditFilter{}, 10, "")
			require.NoError(t, err)
			require.Len(t, all, 2)

			// System filter returns only the system row
			sysOnly, _, err := store.List(ctx, AuditFilter{System: true}, 10, "")
			require.NoError(t, err)
			require.Len(t, sysOnly, 1)
			require.Equal(t, AuditAuthMethodSystem, sysOnly[0].AuthMethod)

			// Combining UserID and System is rejected
			_, _, err = store.List(ctx, AuditFilter{UserID: actor, System: true}, 10, "")
			require.ErrorIs(t, err, ErrAuditFilterConflict)

			return nil, nil
		})
	})
}

func TestAuditStoreInvalidCursor(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			store := tx.AuditStore()
			_, _, err := store.List(ctx, AuditFilter{UserID: "u"}, 10, "not-a-uuid")
			require.ErrorIs(t, err, ErrAuditInvalidCursor)
			return nil, nil
		})
	})
}

func TestAllEventTypes(t *testing.T) {
	all := AllEventTypes()
	require.NotEmpty(t, all)

	seen := make(map[string]struct{}, len(all))
	for _, e := range all {
		// A name here that Insert would reject would make the audit stream filter accept a type that can never match
		require.True(t, EventType(e).Valid(), "%q is not a valid event type", e)

		_, dup := seen[e]
		require.False(t, dup, "%q appears twice", e)
		seen[e] = struct{}{}
	}
}

func TestAuditStoreInsertMany(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))
		store := conn.AuditStore()

		newInput := func(state string) AuditEventInput {
			actor := "user-insert-many"
			return AuditEventInput{
				EventType:    AuditRequestExpire,
				Outcome:      AuditOutcomeSuccess,
				AuthMethod:   AuditAuthMethodSystem,
				ActorUserID:  &actor,
				RequestState: &state,
			}
		}

		// No rows is a no-op
		require.NoError(t, store.InsertMany(t.Context(), nil))

		// If any event is invalid, nothing is written, including rows in earlier batches
		inputs := make([]AuditEventInput, auditInsertBatchSize+1)
		for i := range inputs {
			inputs[i] = newInput("invalid-batch-" + strconv.Itoa(i))
		}
		inputs[len(inputs)-1].EventType = "not.a.real.event"
		err := store.InsertMany(t.Context(), inputs)
		require.ErrorIs(t, err, ErrAuditInvalidEventType)

		events, _, err := store.List(t.Context(), AuditFilter{}, 10, "")
		require.NoError(t, err)
		require.Empty(t, events)

		// Write more rows than fit in a single statement
		count := 2*auditInsertBatchSize + 3
		inputs = make([]AuditEventInput, count)
		for i := range inputs {
			inputs[i] = newInput("batch-" + strconv.Itoa(i))
		}
		require.NoError(t, store.InsertMany(t.Context(), inputs))

		events, _, err = store.List(t.Context(), AuditFilter{UserID: "user-insert-many"}, 500, "")
		require.NoError(t, err)
		require.Len(t, events, count)

		seen := make(map[string]bool, count)
		for _, ev := range events {
			require.Equal(t, AuditRequestExpire, ev.EventType)
			require.Equal(t, AuditAuthMethodSystem, ev.AuthMethod)
			require.JSONEq(t, `{}`, string(ev.Metadata))
			require.NotNil(t, ev.RequestState)
			require.False(t, seen[ev.ID], "duplicate event ID")
			seen[ev.ID] = true
			seen[*ev.RequestState] = true
		}
		for i := range count {
			require.True(t, seen["batch-"+strconv.Itoa(i)], "missing event for batch-%d", i)
		}
	})
}

func TestAuditStoreListUserFilterIncludesTargetedEvents(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		err := RunMigrations(t.Context(), conn, nil)
		require.NoError(t, err)

		_, err = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			store := tx.AuditStore()

			alice := "user-alice"
			bob := "user-bob"
			insert := func(eventType EventType, outcome AuditOutcome, actor *string, target *string) {
				_, iErr := store.Insert(ctx, AuditEventInput{
					EventType:    eventType,
					Outcome:      outcome,
					AuthMethod:   AuditAuthMethodNone,
					ActorUserID:  actor,
					TargetUserID: target,
				})
				require.NoError(t, iErr)
			}

			insert(AuditAuthLoginFinish, AuditOutcomeSuccess, &alice, &alice)
			insert(AuditAuthLogout, AuditOutcomeSuccess, &alice, nil)
			insert(AuditAuthLoginFinish, AuditOutcomeFailure, nil, &alice)
			insert(AuditAuthLoginFinish, AuditOutcomeFailure, nil, &bob)
			insert(AuditAuthLoginFinish, AuditOutcomeFailure, nil, nil)
			insert(AuditAuthLogout, AuditOutcomeSuccess, &bob, &bob)

			events, _, lErr := store.List(ctx, AuditFilter{UserID: alice}, 10, "")
			require.NoError(t, lErr)
			require.Len(t, events, 3)
			for _, e := range events {
				require.True(t, (e.ActorUserID != nil && *e.ActorUserID == alice) || (e.TargetUserID != nil && *e.TargetUserID == alice))
			}

			logins, cursor, lErr := store.List(ctx, AuditFilter{UserID: alice, EventTypes: []EventType{AuditAuthLoginFinish}}, 1, "")
			require.NoError(t, lErr)
			require.Len(t, logins, 1)
			require.NotEmpty(t, cursor)
			more, _, lErr := store.List(ctx, AuditFilter{UserID: alice, EventTypes: []EventType{AuditAuthLoginFinish}}, 10, cursor)
			require.NoError(t, lErr)
			require.Len(t, more, 1)
			require.NotEqual(t, logins[0].ID, more[0].ID)

			return nil, nil
		})
		require.NoError(t, err)
	})
}

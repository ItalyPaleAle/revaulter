package db

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

func TestAuthStoreRegisterUserAndLogin(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			as := tx.AuthStore()

			n, err := as.CountUsers(ctx)
			require.NoError(t, err)
			require.Equal(t, 0, n)

			sess, err := as.RegisterUser(ctx, RegisterUserInput{
				UserID:         "user-1",
				DisplayName:    "Alice",
				WebAuthnUserID: "webauthn-user-1",
				CredentialID:   "cred-1",
				PublicKey:      `{"kty":"EC"}`,
				SignCount:      1,
				SessionTTL:     time.Minute,
			})
			require.NoError(t, err)
			require.NotNil(t, sess)
			require.Equal(t, "user-1", sess.ID)
			require.Equal(t, "Alice", sess.DisplayName)
			require.True(t, strings.HasPrefix(sess.RequestKey, RequestKeyPrefix))
			require.Len(t, sess.RequestKey, len(RequestKeyPrefix)+20)
			require.Empty(t, sess.AllowedIPs)

			gotUser, err := as.GetUserByRequestKey(ctx, sess.RequestKey)
			require.NoError(t, err)
			require.NotNil(t, gotUser)
			require.Equal(t, "user-1", gotUser.ID)

			err = as.Login(ctx, LoginInput{
				UserID:       "user-1",
				CredentialID: "cred-1",
				SignCount:    2,
				SessionTTL:   time.Minute,
			})
			require.NoError(t, err)

			loginSess, err := as.GetUserByID(ctx, "user-1")
			require.NoError(t, err)
			require.NotNil(t, loginSess)
			require.Equal(t, sess.RequestKey, loginSess.RequestKey)

			creds, err := as.ListCredentials(ctx, "user-1")
			require.NoError(t, err)
			require.Len(t, creds, 1)
			require.EqualValues(t, 2, creds[0].SignCount)

			return nil, nil
		})
	})
}

func TestAuthStoreHasUsers(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		ctx := t.Context()
		require.NoError(t, RunMigrations(ctx, conn, nil))

		as := conn.AuthStore()
		hasUsers, err := as.HasUsers(ctx, "")
		require.NoError(t, err)
		require.False(t, hasUsers)

		_, err = ExecuteInTransaction(ctx, conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			rErr := tx.AuthStore().LockUserCreation(ctx)
			if rErr != nil {
				return nil, rErr
			}
			// #nosec G101 -- Hardcoded credentials are test ones
			_, rErr = tx.AuthStore().RegisterUser(ctx, RegisterUserInput{
				UserID:         "only-user",
				WebAuthnUserID: "webauthn-only-user",
				CredentialID:   "cred-only-user",
				PublicKey:      `{}`,
			})
			return nil, rErr
		})
		require.NoError(t, err)

		hasUsers, err = as.HasUsers(ctx, "")
		require.NoError(t, err)
		require.True(t, hasUsers)

		// The user passed as exceptUserID isn't counted
		hasUsers, err = as.HasUsers(ctx, "only-user")
		require.NoError(t, err)
		require.False(t, hasUsers)
	})
}

func TestAuthStoreLoginCounter(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		err := RunMigrations(t.Context(), conn, nil)
		require.NoError(t, err)

		tests := []struct {
			name        string
			firstCount  int64
			secondCount int64
			wantCount   int64
			wantError   bool
		}{
			{name: "out of order", firstCount: 3, secondCount: 2, wantCount: 3, wantError: true},
			{name: "duplicate", firstCount: 3, secondCount: 3, wantCount: 3, wantError: true},
			{name: "increasing", firstCount: 3, secondCount: 4, wantCount: 4},
			{name: "counterless", firstCount: 0, secondCount: 0, wantCount: 0},
			{name: "starts counting", firstCount: 0, secondCount: 2, wantCount: 2},
			{name: "stops counting", firstCount: 3, secondCount: 0, wantCount: 0},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				credentialID := "credential-" + tt.name
				_, err := ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (struct{}, error) {
					_, rErr := tx.AuthStore().RegisterUser(ctx, RegisterUserInput{
						UserID:         tt.name,
						WebAuthnUserID: "webauthn-" + tt.name,
						CredentialID:   credentialID,
						PublicKey:      `{}`,
						SignCount:      1,
					})
					return struct{}{}, rErr
				})
				require.NoError(t, err)

				as := conn.AuthStore()
				err = as.Login(t.Context(), LoginInput{UserID: tt.name, CredentialID: credentialID, SignCount: tt.firstCount})
				require.NoError(t, err)

				// A login verified against an earlier snapshot must still pass the current counter check at write time
				err = as.Login(t.Context(), LoginInput{UserID: tt.name, CredentialID: credentialID, SignCount: tt.secondCount})
				if tt.wantError {
					require.ErrorIs(t, err, ErrInvalidLogin)
				} else {
					require.NoError(t, err)
				}

				creds, err := as.ListCredentials(t.Context(), tt.name)
				require.NoError(t, err)
				require.Len(t, creds, 1)
				require.Equal(t, tt.wantCount, creds[0].SignCount)
			})
		}
	})
}

func TestAuthStorePasswordCanaryAndAllowedIPs(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			as := tx.AuthStore()

			_, err := as.RegisterUser(ctx, RegisterUserInput{
				UserID:         "user-1",
				DisplayName:    "",
				WebAuthnUserID: "webauthn-user-1",
				CredentialID:   "cred-1",
				PublicKey:      `{"kty":"EC"}`,
				SignCount:      1,
				SessionTTL:     time.Minute,
			})
			require.NoError(t, err)

			_, err = as.FinalizeSignup(ctx, FinalizeSignupInput{
				UserID:                "user-1",
				WrappedPrimaryKey:     "canary-1",
				RequestEncXwingPubkey: "dGVzdC1tbGtlbS1wdWJrZXk",
				PubkeyBundleVersion:   3,
			})
			require.NoError(t, err)

			_, err = as.FinalizeSignup(ctx, FinalizeSignupInput{
				UserID:                "user-1",
				WrappedPrimaryKey:     "canary-2",
				RequestEncXwingPubkey: "dGVzdA",
				PubkeyBundleVersion:   3,
			})
			require.ErrorIs(t, err, ErrAlreadyFinalized)

			allowed, err := as.UpdateAllowedIPs(ctx, "user-1", []string{"127.0.0.1", " 10.0.0.0/8 ", "::1", "127.0.0.1"})
			require.NoError(t, err)
			require.Equal(t, []string{"127.0.0.1", "10.0.0.0/8", "::1"}, allowed)

			user, err := as.GetUserByID(ctx, "user-1")
			require.NoError(t, err)
			require.Equal(t, []string{"127.0.0.1", "10.0.0.0/8", "::1"}, user.AllowedIPs)

			allowed, err = as.UpdateAllowedIPs(ctx, "user-1", []string{})
			require.NoError(t, err)
			require.Empty(t, allowed)

			return nil, nil
		})
	})
}

func TestAuthStoreRegenerateRequestKey(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			as := tx.AuthStore()

			sess, err := as.RegisterUser(ctx, RegisterUserInput{
				UserID:         "user-1",
				DisplayName:    "Alice",
				WebAuthnUserID: "webauthn-user-1",
				CredentialID:   "cred-1",
				PublicKey:      `{"kty":"EC"}`,
				SignCount:      1,
				SessionTTL:     time.Minute,
			})
			require.NoError(t, err)

			// RegenerateRequestKey requires the account to be active and ready;
			// finalize the signup first.
			_, err = as.FinalizeSignup(ctx, FinalizeSignupInput{
				UserID:                "user-1",
				RequestEncXwingPubkey: "mlkem-pub",
				PubkeyBundleVersion:   3,
			})
			require.NoError(t, err)

			newKey, err := as.RegenerateRequestKey(ctx, "user-1")
			require.NoError(t, err)
			require.True(t, strings.HasPrefix(newKey, RequestKeyPrefix))
			require.Len(t, newKey, len(RequestKeyPrefix)+20)
			require.NotEqual(t, sess.RequestKey, newKey)

			user, err := as.GetUserByRequestKey(ctx, newKey)
			require.NoError(t, err)
			require.NotNil(t, user)
			require.Equal(t, "user-1", user.ID)

			oldUser, err := as.GetUserByRequestKey(ctx, sess.RequestKey)
			require.NoError(t, err)
			require.Nil(t, oldUser)

			return nil, nil
		})
	})
}

func TestParseAllowedIPsCSV(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected []string
	}{
		{name: "empty string", input: "", expected: nil},
		{name: "whitespace only", input: "  \t  ", expected: nil},
		{name: "single value", input: "127.0.0.1", expected: []string{"127.0.0.1"}},
		{name: "trims and drops empty entries", input: " 127.0.0.1 , , 10.0.0.0/8,   ::1  ", expected: []string{"127.0.0.1", "10.0.0.0/8", "::1"}},
		{name: "all empty entries", input: ", , ,", expected: nil},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := parseAllowedIPsCSV(test.input)
			require.Equal(t, test.expected, result)
		})
	}
}

func TestNormalizeAllowedIPsEmptyInputs(t *testing.T) {
	tests := []struct {
		name  string
		input []string
	}{
		{name: "nil input", input: nil},
		{name: "blank entries only", input: []string{"", "  ", "\t", "\n"}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := NormalizeAllowedIPs(test.input)
			require.NoError(t, err)
			require.Empty(t, result)
		})
	}
}

func TestNormalizeAllowedIPsNormalizesCanonicalizesDeduplicatesAndPreservesOrder(t *testing.T) {
	result, err := NormalizeAllowedIPs([]string{
		" 127.0.0.1 ",
		"10.123.45.67/8",
		"2001:DB8::1",
		"2001:db8::abcd/64",
		"10.0.0.0/8",
		"2001:db8::1",
		"2001:db8::/64",
		"",
		"   ",
		"127.0.0.1",
	})
	require.NoError(t, err)
	require.Equal(t, []string{
		"127.0.0.1",
		"10.0.0.0/8",
		"2001:db8::1",
		"2001:db8::/64",
	}, result)
}

func TestNormalizeAllowedIPsInvalidIP(t *testing.T) {
	result, err := NormalizeAllowedIPs([]string{"127.0.0.1", "not-an-ip"})
	require.Nil(t, result)
	require.ErrorIs(t, err, ErrInvalidIP)
	require.EqualError(t, err, "invalid IP: not-an-ip")
}

func TestNormalizeAllowedIPsLimit(t *testing.T) {
	entries := make([]string, 0, MaxAllowedIPs+1)
	for i := range MaxAllowedIPs {
		entries = append(entries, "10.0.0."+strconv.Itoa(i))
	}

	t.Run("accepts the maximum", func(t *testing.T) {
		// Duplicates and blank entries don't count toward the limit
		input := append([]string{"", "10.0.0.0"}, entries...)
		result, err := NormalizeAllowedIPs(input)
		require.NoError(t, err)
		require.Len(t, result, MaxAllowedIPs)
	})

	t.Run("rejects one more", func(t *testing.T) {
		result, err := NormalizeAllowedIPs(append(entries, "192.168.0.0/16"))
		require.Nil(t, result)
		require.ErrorIs(t, err, ErrTooManyAllowedIPs)
		require.EqualError(t, err, "at most 32 allowed IP addresses or ranges can be set")
	})
}

func TestNormalizeAllowedIPsInvalidCIDR(t *testing.T) {
	result, err := NormalizeAllowedIPs([]string{" 10.0.0.0/33 "})
	require.Nil(t, result)
	require.ErrorIs(t, err, ErrInvalidCIDR)
	require.EqualError(t, err, "invalid CIDR: 10.0.0.0/33")
}

func TestAuthStoreUpdateDisplayName(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			as := tx.AuthStore()

			_, err := as.RegisterUser(ctx, RegisterUserInput{
				UserID:         "user-1",
				DisplayName:    "Alice",
				WebAuthnUserID: "webauthn-user-1",
				CredentialID:   "cred-1",
				PublicKey:      `{"kty":"EC"}`,
				SignCount:      1,
				SessionTTL:     time.Minute,
			})
			require.NoError(t, err)

			_, err = as.FinalizeSignup(ctx, FinalizeSignupInput{
				UserID:                "user-1",
				RequestEncXwingPubkey: "mlkem-pub",
				PubkeyBundleVersion:   3,
			})
			require.NoError(t, err)

			// Successful update
			err = as.UpdateDisplayName(ctx, "user-1", "Bob")
			require.NoError(t, err)
			user, err := as.GetUserByID(ctx, "user-1")
			require.NoError(t, err)
			require.Equal(t, "Bob", user.DisplayName)

			// Empty display name is valid
			err = as.UpdateDisplayName(ctx, "user-1", "")
			require.NoError(t, err)
			user, err = as.GetUserByID(ctx, "user-1")
			require.NoError(t, err)
			require.Empty(t, user.DisplayName)

			// Too-long display name
			err = as.UpdateDisplayName(ctx, "user-1", strings.Repeat("a", 101))
			require.ErrorIs(t, err, ErrDisplayNameTooLong)

			// Non-existent user
			err = as.UpdateDisplayName(ctx, "no-such-user", "Test")
			require.ErrorIs(t, err, ErrUserNotFound)

			return nil, nil
		})
	})
}

func TestAuthStoreUpdateCredentialWrappedKey(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			as := tx.AuthStore()

			_, err := as.RegisterUser(ctx, RegisterUserInput{
				UserID:         "user-1",
				DisplayName:    "Alice",
				WebAuthnUserID: "webauthn-user-1",
				CredentialID:   "cred-1",
				PublicKey:      `{"kty":"EC"}`,
				SignCount:      1,
				SessionTTL:     time.Minute,
			})
			require.NoError(t, err)

			_, err = as.FinalizeSignup(ctx, FinalizeSignupInput{
				UserID:                "user-1",
				WrappedPrimaryKey:     "initial-key",
				RequestEncXwingPubkey: "mlkem-pub",
				PubkeyBundleVersion:   3,
			})
			require.NoError(t, err)

			// The initial wrapped primary key was set on the single credential via FinalizeSignup
			rec, err := as.GetCredentialByCredentialID(ctx, "cred-1", "user-1")
			require.NoError(t, err)
			require.NotNil(t, rec)
			require.Equal(t, "initial-key", rec.WrappedPrimaryKey)

			// Successful update
			err = as.UpdateCredentialWrappedKey(ctx, "cred-1", "user-1", "new-wrapped-key", "new-anchor-key")
			require.NoError(t, err)
			rec, err = as.GetCredentialByCredentialID(ctx, "cred-1", "user-1")
			require.NoError(t, err)
			require.Equal(t, "new-wrapped-key", rec.WrappedPrimaryKey)
			require.Equal(t, "new-anchor-key", rec.WrappedAnchorKey)

			// Empty values would leave the passkey unable to unlock the keys, so they're rejected
			err = as.UpdateCredentialWrappedKey(ctx, "cred-1", "user-1", "", "new-anchor-key")
			require.ErrorIs(t, err, ErrWrappedKeyEmpty)
			err = as.UpdateCredentialWrappedKey(ctx, "cred-1", "user-1", "new-wrapped-key", "")
			require.ErrorIs(t, err, ErrWrappedKeyEmpty)
			rec, err = as.GetCredentialByCredentialID(ctx, "cred-1", "user-1")
			require.NoError(t, err)
			require.Equal(t, "new-wrapped-key", rec.WrappedPrimaryKey)
			require.Equal(t, "new-anchor-key", rec.WrappedAnchorKey)

			// Oversized values return a sentinel, so the server can tell them apart from database errors
			err = as.UpdateCredentialWrappedKey(ctx, "cred-1", "user-1", strings.Repeat("x", 513), "anchor")
			require.ErrorIs(t, err, ErrWrappedKeyTooLarge)
			require.ErrorContains(t, err, "wrappedPrimaryKey")

			err = as.UpdateCredentialWrappedKey(ctx, "cred-1", "user-1", "key", strings.Repeat("x", (32<<10)+1))
			require.ErrorIs(t, err, ErrWrappedKeyTooLarge)
			require.ErrorContains(t, err, "wrappedAnchorKey")

			// Non-existent credential
			err = as.UpdateCredentialWrappedKey(ctx, "no-such-cred", "user-1", "key", "anchor")
			require.ErrorIs(t, err, ErrCredentialNotFound)

			// Credential belonging to a different user
			err = as.UpdateCredentialWrappedKey(ctx, "cred-1", "other-user", "key", "anchor")
			require.ErrorIs(t, err, ErrCredentialNotFound)

			return nil, nil
		})
	})
}

func TestAuthStoreCredentialWrappedKeyEpochRotation(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			as := tx.AuthStore()

			_, err := as.RegisterUser(ctx, RegisterUserInput{
				UserID:         "user-1",
				DisplayName:    "Alice",
				WebAuthnUserID: "webauthn-user-1",
				CredentialID:   "cred-1",
				PublicKey:      `{"kty":"EC"}`,
				SignCount:      1,
				SessionTTL:     time.Minute,
			})
			require.NoError(t, err)

			_, err = as.FinalizeSignup(ctx, FinalizeSignupInput{
				UserID:                "user-1",
				WrappedPrimaryKey:     "wrapped-1-v1",
				RequestEncXwingPubkey: "mlkem-pub",
				PubkeyBundleVersion:   3,
			})
			require.NoError(t, err)

			err = as.AddCredential(ctx, AddCredentialInput{
				UserID:            "user-1",
				CredentialID:      "cred-2",
				DisplayName:       "Second",
				PublicKey:         `{"kty":"EC"}`,
				SignCount:         1,
				WrappedPrimaryKey: "wrapped-2-v1",
				WrappedKeyEpoch:   1,
			})
			require.NoError(t, err)

			rec1, err := as.GetCredentialByCredentialID(ctx, "cred-1", "user-1")
			require.NoError(t, err)
			rec2, err := as.GetCredentialByCredentialID(ctx, "cred-2", "user-1")
			require.NoError(t, err)
			require.EqualValues(t, 1, rec1.WrappedKeyEpoch)
			require.EqualValues(t, 1, rec2.WrappedKeyEpoch)

			newEpoch, err := as.AdvanceWrappedKeyEpoch(ctx, "user-1")
			require.NoError(t, err)
			require.EqualValues(t, 2, newEpoch)

			err = as.UpdateCredentialWrappedKey(ctx, "cred-1", "user-1", "wrapped-1-v2", "anchor-1-v2")
			require.NoError(t, err)

			rec1, err = as.GetCredentialByCredentialID(ctx, "cred-1", "user-1")
			require.NoError(t, err)
			rec2, err = as.GetCredentialByCredentialID(ctx, "cred-2", "user-1")
			require.NoError(t, err)
			require.Equal(t, "wrapped-1-v2", rec1.WrappedPrimaryKey)
			require.Equal(t, "wrapped-2-v1", rec2.WrappedPrimaryKey)
			require.EqualValues(t, 2, rec1.WrappedKeyEpoch)
			require.EqualValues(t, 1, rec2.WrappedKeyEpoch)

			err = as.UpdateCredentialWrappedKey(ctx, "cred-2", "user-1", "wrapped-2-v2", "anchor-2-v2")
			require.NoError(t, err)

			rec2, err = as.GetCredentialByCredentialID(ctx, "cred-2", "user-1")
			require.NoError(t, err)
			require.Equal(t, "wrapped-2-v2", rec2.WrappedPrimaryKey)
			require.EqualValues(t, 2, rec2.WrappedKeyEpoch)

			return nil, nil
		})
	})
}

func TestAuthStoreCredentialCRUD(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		require.NoError(t, RunMigrations(t.Context(), conn, nil))

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			as := tx.AuthStore()

			_, err := as.RegisterUser(ctx, RegisterUserInput{
				UserID:                "user-1",
				DisplayName:           "Alice",
				WebAuthnUserID:        "webauthn-user-1",
				CredentialID:          "cred-1",
				CredentialDisplayName: "My Laptop",
				PublicKey:             `{"kty":"EC"}`,
				SignCount:             1,
				SessionTTL:            time.Minute,
			})
			require.NoError(t, err)

			// List — should have 1 credential with display name and timestamps
			creds, err := as.ListCredentials(ctx, "user-1")
			require.NoError(t, err)
			require.Len(t, creds, 1)
			require.NotEmpty(t, creds[0].ID)
			require.Equal(t, "cred-1", creds[0].CredentialID)
			require.Equal(t, "My Laptop", creds[0].DisplayName)
			require.NotZero(t, creds[0].CreatedAt)
			require.NotZero(t, creds[0].LastUsedAt)

			firstCredID := creds[0].ID

			// Add a second credential
			err = as.AddCredential(ctx, AddCredentialInput{
				UserID:          "user-1",
				CredentialID:    "cred-2",
				DisplayName:     "My Phone",
				PublicKey:       `{"kty":"EC","crv":"P-256"}`,
				SignCount:       0,
				WrappedKeyEpoch: 1,
			})
			require.NoError(t, err)

			creds, err = as.ListCredentials(ctx, "user-1")
			require.NoError(t, err)
			require.Len(t, creds, 2)

			secondCredID := creds[1].ID
			require.Equal(t, "My Phone", creds[1].DisplayName)

			// Rename second credential
			err = as.RenameCredential(ctx, secondCredID, "user-1", "Work Phone")
			require.NoError(t, err)
			creds, err = as.ListCredentials(ctx, "user-1")
			require.NoError(t, err)
			require.Equal(t, "Work Phone", creds[1].DisplayName)

			// Rename with too-long name
			err = as.RenameCredential(ctx, secondCredID, "user-1", strings.Repeat("a", 101))
			require.ErrorIs(t, err, ErrDisplayNameTooLong)

			// Rename nonexistent credential
			err = as.RenameCredential(ctx, "nonexistent-id", "user-1", "test")
			require.ErrorIs(t, err, ErrCredentialNotFound)

			// Rename credential belonging to different user
			err = as.RenameCredential(ctx, secondCredID, "other-user", "test")
			require.ErrorIs(t, err, ErrCredentialNotFound)

			// Delete second credential — should succeed
			err = as.DeleteCredential(ctx, secondCredID, "user-1")
			require.NoError(t, err)
			creds, err = as.ListCredentials(ctx, "user-1")
			require.NoError(t, err)
			require.Len(t, creds, 1)
			require.Equal(t, firstCredID, creds[0].ID)

			// Delete last credential — should fail
			err = as.DeleteCredential(ctx, firstCredID, "user-1")
			require.ErrorIs(t, err, ErrLastCredential)

			// Delete nonexistent credential
			err = as.DeleteCredential(ctx, "nonexistent-id", "user-1")
			require.ErrorIs(t, err, ErrCredentialNotFound)

			return nil, nil
		})
	})
}

func TestAuthStoreAddCredentialEpoch(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		err := RunMigrations(t.Context(), conn, nil)
		require.NoError(t, err)

		_, _ = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			as := tx.AuthStore()
			registerReadyUser(t, ctx, as, "user-1")

			newCredential := func(credentialID string, epoch int64) AddCredentialInput {
				return AddCredentialInput{
					UserID:          "user-1",
					CredentialID:    credentialID,
					PublicKey:       `{"kty":"EC"}`,
					WrappedKeyEpoch: epoch,
				}
			}

			// The user is at epoch 1, so a credential can't claim a newer one
			err := as.AddCredential(ctx, newCredential("cred-epoch-2", 2))
			require.ErrorIs(t, err, ErrWrappedKeyEpochChanged)

			err = as.AddCredential(ctx, newCredential("cred-epoch-0", 0))
			require.ErrorContains(t, err, "wrappedKeyEpoch must be positive")

			_, err = as.AdvanceWrappedKeyEpoch(ctx, "user-1")
			require.NoError(t, err)

			err = as.AddCredential(ctx, newCredential("cred-epoch-2", 2))
			require.NoError(t, err)
			rec, err := as.GetCredentialByCredentialID(ctx, "cred-epoch-2", "user-1")
			require.NoError(t, err)
			require.NotNil(t, rec)
			require.EqualValues(t, 2, rec.WrappedKeyEpoch)

			// A credential added from a passkey that missed the password change keeps that older epoch, so it shows as not updated
			err = as.AddCredential(ctx, newCredential("cred-epoch-1", 1))
			require.NoError(t, err)
			rec, err = as.GetCredentialByCredentialID(ctx, "cred-epoch-1", "user-1")
			require.NoError(t, err)
			require.NotNil(t, rec)
			require.EqualValues(t, 1, rec.WrappedKeyEpoch)

			err = as.AddCredential(ctx, AddCredentialInput{UserID: "user-missing", CredentialID: "cred-missing", PublicKey: `{}`, WrappedKeyEpoch: 1})
			require.ErrorIs(t, err, ErrUserNotFound)

			return nil, nil
		})
	})
}

func TestAuthStoreGetUserByIDForUpdateSerializesEpochChanges(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		err := RunMigrations(t.Context(), conn, nil)
		require.NoError(t, err)

		_, err = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			registerReadyUser(t, ctx, tx.AuthStore(), "user-1")
			return nil, nil
		})
		require.NoError(t, err)

		// While a passkey is being added with the user locked, a password change that advances the epoch must wait
		advanced := make(chan error, 1)
		var advancedEarly bool
		_, err = ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			as := tx.AuthStore()
			user, rErr := as.GetUserByIDForUpdate(ctx, "user-1")
			if rErr != nil {
				return nil, rErr
			}

			go func() {
				_, aErr := ExecuteInTransaction(t.Context(), conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (int64, error) {
					return tx.AuthStore().AdvanceWrappedKeyEpoch(ctx, "user-1")
				})
				advanced <- aErr
			}()

			select {
			case <-advanced:
				advancedEarly = true
			case <-time.After(500 * time.Millisecond):
				// The password change is still waiting
			}

			return nil, as.AddCredential(ctx, AddCredentialInput{
				UserID:          "user-1",
				CredentialID:    "cred-new",
				PublicKey:       `{"kty":"EC"}`,
				WrappedKeyEpoch: user.WrappedKeyEpoch,
			})
		})
		require.NoError(t, err)
		require.False(t, advancedEarly, "the epoch changed while the user was locked")

		select {
		case err = <-advanced:
			require.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Fatal("the password change didn't complete after the lock was released")
		}

		// The new credential keeps the epoch it was created for, so it's reported as stale after the password change
		as := conn.AuthStore()
		user, err := as.GetUserByID(t.Context(), "user-1")
		require.NoError(t, err)
		require.EqualValues(t, 2, user.WrappedKeyEpoch)
		rec, err := as.GetCredentialByCredentialID(t.Context(), "cred-new", "user-1")
		require.NoError(t, err)
		require.NotNil(t, rec)
		require.EqualValues(t, 1, rec.WrappedKeyEpoch)
	})
}

func TestMigrationReplacesRequestKeysOfEarlierReleases(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		ctx := t.Context()

		// Migrate only up to the level before the X-Wing request key, and add a user like an earlier release did
		err := RunMigrationsUpTo(ctx, conn, nil, 6)
		require.NoError(t, err)
		_, err = conn.Exec(ctx,
			`INSERT INTO v2_users
				(id, display_name, status, webauthn_user_id, request_key, request_enc_ecdh_pubkey, request_enc_mlkem_pubkey,
				anchor_es384_public_key, anchor_mldsa87_public_key, pubkey_bundle_signature_es384, pubkey_bundle_signature_mldsa87,
				pubkey_bundle_version, ready, created_at, updated_at)
				VALUES ('ursula', 'Ursula', 'active', 'wa-ursula', 'rk-ursula', 'ecdh', 'mlkem', 'es384', 'mldsa87', 'sig-es', 'sig-ml', 2, true, 100, 200)`,
		)
		require.NoError(t, err)

		err = RunMigrations(ctx, conn, nil)
		require.NoError(t, err)

		// The old keys and bundle are gone, and the anchor is kept, so pins stay valid
		user, err := conn.AuthStore().GetUserByID(ctx, "ursula")
		require.NoError(t, err)
		require.NotNil(t, user)
		assert.Empty(t, user.RequestEncXwingPubkey)
		assert.Empty(t, user.PubkeyBundleSignatureEs384)
		assert.Empty(t, user.PubkeyBundleSignatureMldsa87)
		assert.EqualValues(t, 0, user.PubkeyBundleVersion)
		assert.Equal(t, "es384", user.AnchorEs384PublicKey)
		assert.Equal(t, "mldsa87", user.AnchorMldsa87PublicKey)
		assert.True(t, user.Ready)

		// The old columns are dropped
		var ecdh string
		err = conn.QueryRow(ctx, `SELECT request_enc_ecdh_pubkey FROM v2_users WHERE id = 'ursula'`).Scan(&ecdh)
		require.Error(t, err)
		err = conn.QueryRow(ctx, `SELECT request_enc_mlkem_pubkey FROM v2_users WHERE id = 'ursula'`).Scan(&ecdh)
		require.Error(t, err)
	})
}

func TestSetPubkeyBundle(t *testing.T) {
	runDBTest(t, func(t *testing.T, conn *DB) {
		ctx := t.Context()
		err := RunMigrations(ctx, conn, nil)
		require.NoError(t, err)

		_, err = ExecuteInTransaction(ctx, conn, 30*time.Second, func(ctx context.Context, tx *DbTx) (any, error) {
			as := tx.AuthStore()
			_, rErr := as.RegisterUser(ctx, RegisterUserInput{
				UserID:         "victor",
				WebAuthnUserID: "wa-victor",
				CredentialID:   "cred-victor",
				PublicKey:      `{}`,
			})
			require.NoError(t, rErr)

			// A user that hasn't finalized the signup can't get a bundle this way
			_, rErr = as.SetPubkeyBundle(ctx, SetPubkeyBundleInput{UserID: "victor", RequestEncXwingPubkey: "xwing-1", PubkeyBundleVersion: 3})
			require.ErrorIs(t, rErr, ErrUserNotFound)

			_, rErr = as.FinalizeSignup(ctx, FinalizeSignupInput{UserID: "victor", PubkeyBundleVersion: 3})
			require.NoError(t, rErr)

			user, rErr := as.SetPubkeyBundle(ctx, SetPubkeyBundleInput{
				UserID:                       "victor",
				RequestEncXwingPubkey:        "xwing-1",
				PubkeyBundleSignatureEs384:   "sig-es",
				PubkeyBundleSignatureMldsa87: "sig-ml",
				PubkeyBundleVersion:          3,
			})
			require.NoError(t, rErr)
			assert.Equal(t, "xwing-1", user.RequestEncXwingPubkey)
			assert.Equal(t, "sig-es", user.PubkeyBundleSignatureEs384)
			assert.Equal(t, "sig-ml", user.PubkeyBundleSignatureMldsa87)
			assert.EqualValues(t, 3, user.PubkeyBundleVersion)

			// The key is set once only
			_, rErr = as.SetPubkeyBundle(ctx, SetPubkeyBundleInput{UserID: "victor", RequestEncXwingPubkey: "xwing-2", PubkeyBundleVersion: 3})
			require.ErrorIs(t, rErr, ErrPubkeyBundleAlreadySet)

			user, rErr = as.GetUserByID(ctx, "victor")
			require.NoError(t, rErr)
			assert.Equal(t, "xwing-1", user.RequestEncXwingPubkey)

			_, rErr = as.SetPubkeyBundle(ctx, SetPubkeyBundleInput{UserID: "nobody", RequestEncXwingPubkey: "xwing-1", PubkeyBundleVersion: 3})
			require.ErrorIs(t, rErr, ErrUserNotFound)

			return nil, nil
		})
		require.NoError(t, err)

		// A user that isn't active can't get a bundle either
		_, err = conn.Exec(ctx,
			`INSERT INTO v2_users (id, display_name, status, webauthn_user_id, request_key, ready, created_at, updated_at)
				VALUES ('wendy', 'Wendy', 'disabled', 'wa-wendy', 'rk-wendy', true, 100, 200)`,
		)
		require.NoError(t, err)
		_, err = conn.AuthStore().SetPubkeyBundle(ctx, SetPubkeyBundleInput{UserID: "wendy", RequestEncXwingPubkey: "xwing-1", PubkeyBundleVersion: 3})
		require.ErrorIs(t, err, ErrUserNotFound)

		user, err := conn.AuthStore().GetUserByID(ctx, "wendy")
		require.NoError(t, err)
		require.NotNil(t, user)
		assert.Empty(t, user.RequestEncXwingPubkey)
	})
}

func TestUserHasRequestEncKey(t *testing.T) {
	assert.True(t, (&User{RequestEncXwingPubkey: "xwing", PubkeyBundleVersion: protocolv2.PubkeyBundleVersion}).HasRequestEncKey())

	// Accounts created before v3 have no key, and bundles of earlier versions covered other keys
	assert.False(t, (&User{PubkeyBundleVersion: protocolv2.PubkeyBundleVersion}).HasRequestEncKey())
	assert.False(t, (&User{RequestEncXwingPubkey: "xwing", PubkeyBundleVersion: 2}).HasRequestEncKey())
	assert.False(t, (&User{}).HasRequestEncKey())
}

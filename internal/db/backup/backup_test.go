package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/db"
)

// fixtureBackup is the in-memory representation of a backup file used by the round-trip tests
type fixtureBackup struct {
	SchemaLevel int
	Tables      []fixtureTable
}

type fixtureTable struct {
	Name    string
	Columns []string
	Rows    [][]any
}

const (
	fxUserAID   = "user-A"
	fxUserBID   = "user-B"
	fxCredAID   = "cred-A"
	fxRequestID = "req-state-1"
	fxSigningID = "sk-1"
	fxAuditID1  = "11111111-1111-4111-8111-111111111111"
	fxAuditID2  = "22222222-2222-4222-8222-222222222222"
)

// canonicalFixture builds the canonical fixture used by the round-trip tests
//
// The values are chosen to exercise every supported columnKind: text, bool, uuid, json (jsonb on Postgres), int64, and nullable columns
//
// The fixture is at the latest schema level, with the columns of that level
func canonicalFixture() fixtureBackup {
	const ts = int64(1700000000)

	return fixtureBackup{
		SchemaLevel: latestSchemaLevel,
		Tables: []fixtureTable{
			tableFixture("v2_audit_events", [][]any{
				{fxAuditID1, ts, "auth.login.finish", "success", "session", fxUserAID, fxUserAID, nil, nil, fxRequestID, "http-1", "127.0.0.1", "ua/1.0", `{"flow":"webauthn"}`},
				{fxAuditID2, ts + 1, "auth.logout", "success", "session", fxUserBID, nil, nil, nil, nil, nil, nil, nil, `{}`},
			}),
			tableFixture("v2_kv", [][]any{
				{"some_setting", "some-value", "etag-1"},
			}),
			tableFixture("v2_users", [][]any{
				{fxUserAID, "Alice", "active", "wa-A", "rk-A", "es384-A", "mldsa-A", "sig-es-A", "sig-mldsa-A", int64(1), "10.0.0.0/8", true, ts, ts, int64(1), true, true, `[{"id":"oidc-1","issuer":"https://token.actions.githubusercontent.com","audience":"https://revaulter.example.com","subject":"repo:example/app:*","createdAt":1700000000}]`, "xwing-A"},
				{fxUserBID, "Bob", "active", "wa-B", "rk-B", "", "", "", "", int64(2), "", false, ts - 100, ts - 50, int64(2), true, false, `[]`, ""},
			}),
			tableFixture("v2_published_signing_keys", [][]any{
				{fxSigningID, fxUserAID, "ES384", "label-1", `{"jwk":1}`, "PEMDATA", true, "pub-payload", "pub-sig-es", "pub-sig-mldsa", ts, ts},
			}),
			tableFixture("v2_user_credentials", [][]any{
				{fxCredAID, fxUserAID, "raw-cred-id", "Cred-A", "pubkey-blob", int64(7), "wpk", "wak", "att-payload", "att-sig-es", "att-sig-mldsa", int64(1), ts, ts + 10},
			}),
		},
	}
}

// tableFixture builds a fixtureTable with the columns of the latest schema level, validating that each row has one value per column
func tableFixture(name string, rows [][]any) fixtureTable {
	return tableFixtureAtLevel(latestSchemaLevel, name, rows)
}

// tableFixtureAtLevel builds a fixtureTable with the columns of the schema level, validating that each row has one value per column
func tableFixtureAtLevel(level int, name string, rows [][]any) fixtureTable {
	var spec tableSpec
	for _, s := range tablesAtLevel(level) {
		if s.name == name {
			spec = s
			break
		}
	}
	if spec.name == "" {
		panic("unknown table: " + name)
	}

	cols := spec.columnNames()
	for i, row := range rows {
		if len(row) != len(cols) {
			panic(fmt.Sprintf("fixture row %d for table %q has %d values; expected %d", i, name, len(row), len(cols)))
		}
	}

	return fixtureTable{
		Name:    name,
		Columns: cols,
		Rows:    rows,
	}
}

// writeFixture serialises fb to w using the streaming backup format
func writeFixture(w io.Writer, fb fixtureBackup) error {
	_, err := w.Write(magicHeader[:])
	if err != nil {
		return err
	}

	h := sha256.New()
	enc := encMode.NewEncoder(io.MultiWriter(w, h))

	err = enc.Encode(fileHeader{
		Version:     formatVersion,
		CreatedAt:   1700000000,
		SchemaLevel: fb.SchemaLevel,
		TableCount:  len(fb.Tables),
	})
	if err != nil {
		return err
	}

	for _, t := range fb.Tables {
		err = enc.Encode(tableHeader{
			Name:    t.Name,
			Columns: t.Columns,
		})
		if err != nil {
			return err
		}

		for _, row := range t.Rows {
			err = enc.Encode(row)
			if err != nil {
				return err
			}
		}

		// End-of-table sentinel
		err = enc.Encode(nil)
		if err != nil {
			return err
		}
	}

	_, err = w.Write(h.Sum(nil))
	if err != nil {
		return err
	}
	return nil
}

// readFixture decodes a streaming backup blob into the in-memory fixture form
// CreatedAt is intentionally not captured: it is volatile (time.Now) and not part of the data round-trip
func readFixture(t *testing.T, r io.Reader) fixtureBackup {
	t.Helper()

	var magic [4]byte
	_, err := io.ReadFull(r, magic[:])
	require.NoError(t, err)
	require.Equal(t, magicHeader, magic, "magic header mismatch")

	checksumReader := newBackupChecksumReader(r)
	dec := decMode.NewDecoder(checksumReader)

	var hdr fileHeader
	require.NoError(t, dec.Decode(&hdr))
	require.Equal(t, formatVersion, hdr.Version)

	fb := fixtureBackup{
		SchemaLevel: hdr.SchemaLevel,
		Tables:      make([]fixtureTable, 0, hdr.TableCount),
	}

	for range hdr.TableCount {
		var tHdr tableHeader
		require.NoError(t, dec.Decode(&tHdr))

		var rows [][]any
		for {
			var row []any
			require.NoError(t, dec.Decode(&row))
			if row == nil {
				break
			}
			rows = append(rows, row)
		}

		fb.Tables = append(fb.Tables, fixtureTable{
			Name:    tHdr.Name,
			Columns: tHdr.Columns,
			Rows:    rows,
		})
	}

	require.NoError(t, checksumReader.Verify())
	return fb
}

// --- round-trip tests ---

func TestBackupRestoreRoundTrip_SQLite(t *testing.T) {
	conn := newSQLiteTestDB(t)
	runRoundTrip(t, conn)
}

func TestBackupRestoreRoundTrip_Postgres(t *testing.T) {
	conn := newPostgresTestDB(t)
	runRoundTrip(t, conn)
}

// TestRestore_RefusesNonEmptyTarget verifies Restore aborts with ErrTargetNotEmpty when the target already has migration metadata
func TestRestore_RefusesNonEmptyTarget_SQLite(t *testing.T) {
	runRefusesNonEmptyTarget(t, newSQLiteTestDB(t))
}

func TestRestore_RefusesNonEmptyTarget_Postgres(t *testing.T) {
	runRefusesNonEmptyTarget(t, newPostgresTestDB(t))
}

func runRefusesNonEmptyTarget(t *testing.T, conn *db.DB) {
	t.Helper()

	// Migrate the target so metadata has a non-zero level
	require.NoError(t, db.RunMigrations(t.Context(), conn, nil))

	// Encode a fixture and try to restore — should refuse
	var fixtureBytes bytes.Buffer
	require.NoError(t, writeFixture(&fixtureBytes, canonicalFixture()))

	err := Restore(t.Context(), conn, &fixtureBytes)
	require.ErrorIs(t, err, ErrTargetNotEmpty)
}

func runRoundTrip(t *testing.T, conn *db.DB) {
	t.Helper()

	fixture := canonicalFixture()

	// Encode the fixture to a backup blob
	var fixtureBytes bytes.Buffer
	require.NoError(t, writeFixture(&fixtureBytes, fixture))

	// Restore into the fresh DB
	// Restore applies migrations itself
	// We deliberately do not call db.RunMigrations beforehand
	require.NoError(t, Restore(t.Context(), conn, &fixtureBytes))

	// Sanity check: each table has the expected row count
	for _, table := range fixture.Tables {
		var got int64
		err := conn.QueryRow(t.Context(), "SELECT COUNT(*) FROM "+table.Name).Scan(&got)
		require.NoError(t, err, "counting rows in %s", table.Name)
		require.Equal(t, int64(len(table.Rows)), got, "row count for %s", table.Name)
	}

	// Re-export and compare
	var actualBytes bytes.Buffer
	require.NoError(t, Backup(t.Context(), conn.DatabaseConn, &actualBytes))

	actual := readFixture(t, &actualBytes)

	require.Equal(t, fixture.SchemaLevel, actual.SchemaLevel, "schema level mismatch")
	require.Len(t, fixture.Tables, len(actual.Tables), "table count")

	expByName := indexFixtureTables(fixture.Tables)
	actByName := indexFixtureTables(actual.Tables)

	for name, exp := range expByName {
		act, ok := actByName[name]
		require.True(t, ok, "table %q missing from re-exported backup", name)
		require.Equal(t, exp.Columns, act.Columns, "columns differ for %q", name)
		requireRowsEqual(t, name, exp.Columns, exp.Rows, act.Rows)
	}
}

func indexFixtureTables(tables []fixtureTable) map[string]fixtureTable {
	out := make(map[string]fixtureTable, len(tables))
	for _, t := range tables {
		out[t.Name] = t
	}
	return out
}

// sortRows returns a copy of rows sorted by the canonical key (first column, stringified)
//
// Row ordering from a SELECT without ORDER BY is implementation-defined, so the test must not rely on it
func sortRows(rows [][]any) [][]any {
	out := make([][]any, len(rows))
	copy(out, rows)
	sort.Slice(out, func(i, j int) bool {
		return fmt.Sprintf("%v", out[i][0]) < fmt.Sprintf("%v", out[j][0])
	})
	return out
}

// requireRowsEqual asserts that two sets of rows from the same table hold the same values, regardless of row order
func requireRowsEqual(t *testing.T, table string, columns []string, exp [][]any, act [][]any) {
	t.Helper()

	tables := tablesAtLevel(latestSchemaLevel)
	idx := slices.IndexFunc(tables, func(spec tableSpec) bool {
		return spec.name == table
	})
	require.GreaterOrEqual(t, idx, 0, "table %q has no backup spec", table)

	isJSON := make(map[string]bool, len(tables[idx].columns))
	for _, c := range tables[idx].columns {
		isJSON[c.name] = c.kind == colKindJSON
	}

	exp = sortRows(exp)
	act = sortRows(act)
	require.Len(t, act, len(exp), "row count for %q", table)

	for i := range exp {
		expRow := slices.Clone(exp[i])
		actRow := slices.Clone(act[i])

		for j, name := range columns {
			// A NULL JSON value is left in place, so the row comparison checks it is still NULL
			if !isJSON[name] || expRow[j] == nil {
				continue
			}

			require.JSONEq(t, fmt.Sprint(expRow[j]), fmt.Sprint(actRow[j]), "%s.%s differs in row %d", table, name, i)

			// Blank out the checked JSON value so the row comparison covers only the other columns
			expRow[j], actRow[j] = nil, nil
		}

		require.Equal(t, expRow, actRow, "row %d differs for %q", i, table)
	}
}

// TestBackupSkipsTheAuditShippingKey verifies the backup format carries neither backend's audit stream shipping key
func TestBackupSkipsTheAuditShippingKey(t *testing.T) {
	for _, spec := range tableHistory {
		if spec.name != "v2_audit_events" {
			continue
		}

		// seq is meaningful only on SQLite and xact_id only on Postgres, while backups restore in either direction
		require.NotContains(t, spec.columnNames(), "seq")
		require.NotContains(t, spec.columnNames(), "xact_id")
	}
}

// TestBackupIncludesTheKVTable verifies v2_kv is backed up, with only the audit stream cursor row left out
func TestBackupIncludesTheKVTable(t *testing.T) {
	tables := tablesAtLevel(latestSchemaLevel)
	names := make([]string, 0, len(tables))
	for _, spec := range tables {
		names = append(names, spec.name)
	}
	require.Contains(t, names, "v2_kv")

	filter, ok := rowFilters["v2_kv"]
	require.True(t, ok, "v2_kv must be filtered, or a stale audit stream cursor would be restored into a fresh instance")
	require.Equal(t, []any{db.AuditStreamCursorKey}, filter.args)
}

func TestBackupExcludesTheAuditStreamCursor_SQLite(t *testing.T) {
	runExcludesAuditStreamCursor(t, newSQLiteTestDB(t))
}

func TestBackupExcludesTheAuditStreamCursor_Postgres(t *testing.T) {
	runExcludesAuditStreamCursor(t, newPostgresTestDB(t))
}

// runExcludesAuditStreamCursor checks that the cursor row is left out of a backup while the rest of v2_kv survives
func runExcludesAuditStreamCursor(t *testing.T, conn *db.DB) {
	t.Helper()

	require.NoError(t, db.RunMigrations(t.Context(), conn, nil))

	kv := conn.KVStore()
	_, _, err := kv.SetIfAbsent(t.Context(), db.AuditStreamCursorKey, "v=1;seq=42;xactId=;eventId=;eventCreatedAt=0")
	require.NoError(t, err)
	_, _, err = kv.SetIfAbsent(t.Context(), "unrelated_key", "keep-me")
	require.NoError(t, err)

	var buf bytes.Buffer
	require.NoError(t, Backup(t.Context(), conn.DatabaseConn, &buf))

	fb := readFixture(t, &buf)

	var kvTable fixtureTable
	for _, table := range fb.Tables {
		if table.Name == "v2_kv" {
			kvTable = table
			break
		}
	}
	require.Equal(t, "v2_kv", kvTable.Name, "v2_kv missing from the backup")

	// The cursor is instance-local, so it does not travel
	// Everything else in the table does
	require.Len(t, kvTable.Rows, 1)
	require.Equal(t, "unrelated_key", kvTable.Rows[0][0])
}

func TestRestoreRegeneratesTheAuditShippingKey_SQLite(t *testing.T) {
	runRegeneratesShippingKey(t, newSQLiteTestDB(t))
}

func TestRestoreRegeneratesTheAuditShippingKey_Postgres(t *testing.T) {
	runRegeneratesShippingKey(t, newPostgresTestDB(t))
}

// runRegeneratesShippingKey checks that the shipping key is assigned by the restoring database rather than carried over from the backup
func runRegeneratesShippingKey(t *testing.T, conn *db.DB) {
	t.Helper()

	var fixtureBytes bytes.Buffer
	require.NoError(t, writeFixture(&fixtureBytes, canonicalFixture()))
	require.NoError(t, Restore(t.Context(), conn, &fixtureBytes))

	query := "SELECT CAST(seq AS TEXT) FROM v2_audit_events ORDER BY id"
	if conn.Kind() == db.BackendPostgres {
		query = "SELECT xact_id::text FROM v2_audit_events ORDER BY id"
	}

	rows, err := conn.Query(t.Context(), query)
	require.NoError(t, err)
	defer rows.Close()

	var values []string
	for rows.Next() {
		var v string
		require.NoError(t, rows.Scan(&v))
		values = append(values, v)
	}
	require.NoError(t, rows.Err())

	// Both rows get a freshly-assigned, non-empty key: AUTOINCREMENT assigns seq in insertion order, and the Postgres column default assigns the restoring transaction's xid
	require.Len(t, values, 2)
	for _, v := range values {
		require.NotEmpty(t, v)
		require.NotEqual(t, "0", v)
	}
}

// --- error-path tests ---

func TestRestore_SchemaLevelTooNew(t *testing.T) {
	conn := newSQLiteTestDB(t)

	// Craft a backup that claims a SchemaLevel beyond what the bundled migrations can satisfy
	// Restore must return an error ("binary too old") before touching any rows
	var buf bytes.Buffer
	err := writeFixture(&buf, fixtureBackup{
		SchemaLevel: 9999,
		Tables:      nil,
	})
	require.NoError(t, err)

	restoreErr := Restore(t.Context(), conn, &buf)
	require.Error(t, restoreErr)
	require.ErrorContains(t, restoreErr, "9999")
}

func TestRestore_UnrecognizedColumnRejected(t *testing.T) {
	conn := newSQLiteTestDB(t)

	// Craft a backup with a known table but a column name that doesn't exist in the schema
	// Restore must reject it before executing any SQL, preventing identifier injection
	var buf bytes.Buffer
	err := writeFixture(&buf, fixtureBackup{
		SchemaLevel: 1,
		Tables: []fixtureTable{
			{
				Name:    "v2_users",
				Columns: []string{"id; DROP TABLE v2_users; --"},
				Rows:    [][]any{{"val"}},
			},
		},
	})
	require.NoError(t, err)

	restoreErr := Restore(t.Context(), conn, &buf)
	require.Error(t, restoreErr)
	require.ErrorContains(t, restoreErr, "not a recognized column")
}

func TestRestore_ChecksumMismatchRejected(t *testing.T) {
	conn := newSQLiteTestDB(t)

	var buf bytes.Buffer
	err := writeFixture(&buf, canonicalFixture())
	require.NoError(t, err)

	raw := buf.Bytes()
	raw[len(raw)-1] ^= 0xff

	restoreErr := Restore(t.Context(), conn, bytes.NewReader(raw))
	require.Error(t, restoreErr)
	require.ErrorContains(t, restoreErr, "backup checksum mismatch")
}

func TestRestore_MissingChecksumRejected(t *testing.T) {
	conn := newSQLiteTestDB(t)

	var buf bytes.Buffer
	err := writeFixture(&buf, canonicalFixture())
	require.NoError(t, err)

	raw := buf.Bytes()
	raw = raw[:len(raw)-sha256.Size]

	restoreErr := Restore(t.Context(), conn, bytes.NewReader(raw))
	require.Error(t, restoreErr)
}

// --- DB setup ---

func newSQLiteTestDB(t *testing.T) *db.DB {
	t.Helper()

	h := sha256.Sum256([]byte(t.Name()))
	dbName := hex.EncodeToString(h[:12])
	conn, err := db.Open(t.Context(), "file:"+dbName+"?mode=memory")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close(t.Context()) })
	return conn
}

// newPostgresTestDB connects to the Postgres instance pointed at by TEST_POSTGRES_DSN, in an isolated schema unique to this test
//
// Skips the test if TEST_POSTGRES_DSN is unset
func newPostgresTestDB(t *testing.T) *db.DB {
	t.Helper()

	dsn := os.Getenv("TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("TEST_POSTGRES_DSN not set; skipping Postgres test")
	}

	h := sha256.Sum256([]byte(t.Name()))
	schemaName := "t" + hex.EncodeToString(h[:12])

	// Create a fresh schema using a direct pgx pool (no search_path override)
	setupCfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	setupPool, err := pgxpool.NewWithConfig(t.Context(), setupCfg)
	require.NoError(t, err)
	_, err = setupPool.Exec(t.Context(), "DROP SCHEMA IF EXISTS "+schemaName+" CASCADE")
	require.NoError(t, err)
	_, err = setupPool.Exec(t.Context(), "CREATE SCHEMA "+schemaName)
	setupPool.Close()
	require.NoError(t, err)

	// Append search_path to the DSN so pgx pins all sessions to our isolated schema
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	conn, err := db.Open(t.Context(), dsn+sep+"search_path="+schemaName)
	require.NoError(t, err)

	t.Cleanup(func() {
		_ = conn.Close(t.Context())

		// Drop the schema using a fresh context — t.Context() may already be done by cleanup time
		cleanCfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cleanPool, err := pgxpool.NewWithConfig(ctx, cleanCfg)
		if err != nil {
			return
		}
		defer cleanPool.Close()
		_, _ = cleanPool.Exec(ctx, "DROP SCHEMA IF EXISTS "+schemaName+" CASCADE")
	})

	return conn
}

// fixtureRow returns a row with the columns of the table at the schema level, in order, taking the values from the map
// Every column of the table at that level must have a value
func fixtureRow(t *testing.T, level int, table string, values map[string]any) []any {
	t.Helper()

	idx := slices.IndexFunc(tablesAtLevel(level), func(spec tableSpec) bool {
		return spec.name == table
	})
	require.GreaterOrEqual(t, idx, 0, "table %q doesn't exist at level %d", table, level)
	spec := tablesAtLevel(level)[idx]
	require.Len(t, values, len(spec.columns), "values for %q at level %d", table, level)

	row := make([]any, len(spec.columns))
	for i, c := range spec.columns {
		v, ok := values[c.name]
		require.True(t, ok, "missing value for %s.%s", table, c.name)
		row[i] = v
	}
	return row
}

func TestRestoreBackupFromBeforeAMigrationThatDropsColumns_SQLite(t *testing.T) {
	runRestoreBeforeDroppedColumns(t, newSQLiteTestDB(t))
}

func TestRestoreBackupFromBeforeAMigrationThatDropsColumns_Postgres(t *testing.T) {
	runRestoreBeforeDroppedColumns(t, newPostgresTestDB(t))
}

// runRestoreBeforeDroppedColumns restores a backup made at level 6, which has the request key columns that migration 7 drops
// The restore must use the schema of level 6, and the migrations applied afterwards must transform the data
func runRestoreBeforeDroppedColumns(t *testing.T, conn *db.DB) {
	t.Helper()

	const level = 6
	const ts = int64(1700000000)
	fixture := fixtureBackup{
		SchemaLevel: level,
		Tables: []fixtureTable{
			tableFixtureAtLevel(level, "v2_users", [][]any{
				fixtureRow(t, level, "v2_users", map[string]any{
					"id":                              fxUserAID,
					"display_name":                    "Alice",
					"status":                          "active",
					"webauthn_user_id":                "wa-A",
					"request_key":                     "rk-A",
					"request_enc_ecdh_pubkey":         "ecdh-A",
					"request_enc_mlkem_pubkey":        "mlkem-A",
					"anchor_es384_public_key":         "es384-A",
					"anchor_mldsa87_public_key":       "mldsa-A",
					"pubkey_bundle_signature_es384":   "sig-es-A",
					"pubkey_bundle_signature_mldsa87": "sig-mldsa-A",
					"wrapped_key_epoch":               int64(1),
					"allowed_ips":                     "",
					"ready":                           true,
					"created_at":                      ts,
					"updated_at":                      ts,
					"pubkey_bundle_version":           int64(2),
					"request_key_enabled":             true,
					"request_oidc_enabled":            false,
					"request_oidc":                    `[]`,
				}),
			}),
		},
	}

	var fixtureBytes bytes.Buffer
	err := writeFixture(&fixtureBytes, fixture)
	require.NoError(t, err)
	err = Restore(t.Context(), conn, &fixtureBytes)
	require.NoError(t, err)

	// The database is at the backup's level, with the old columns and their values
	var ecdh, mlkem string
	err = conn.QueryRow(t.Context(), `SELECT request_enc_ecdh_pubkey, request_enc_mlkem_pubkey FROM v2_users WHERE id = $1`, fxUserAID).Scan(&ecdh, &mlkem)
	require.NoError(t, err)
	require.Equal(t, "ecdh-A", ecdh)
	require.Equal(t, "mlkem-A", mlkem)

	// The application applies the remaining migrations on its next startup
	err = db.RunMigrations(t.Context(), conn, nil)
	require.NoError(t, err)

	user, err := conn.AuthStore().GetUserByID(t.Context(), fxUserAID)
	require.NoError(t, err)
	require.NotNil(t, user)
	require.Equal(t, "Alice", user.DisplayName)
	require.Equal(t, "es384-A", user.AnchorEs384PublicKey)
	require.Empty(t, user.RequestEncXwingPubkey)
	require.Empty(t, user.PubkeyBundleSignatureEs384)
	require.EqualValues(t, 0, user.PubkeyBundleVersion)

	//nolint:rowserrcheck,sqlclosecheck
	_, err = conn.Query(t.Context(), `SELECT request_enc_ecdh_pubkey FROM v2_users`)
	require.Error(t, err, "migration 7 drops the old request key columns")
}

func TestBackupRefusesANewerSchema(t *testing.T) {
	conn := newSQLiteTestDB(t)
	err := db.RunMigrations(t.Context(), conn, nil)
	require.NoError(t, err)

	// A newer binary migrated the database further
	_, err = conn.Exec(t.Context(), `UPDATE `+metadataTableName+` SET value = '99' WHERE key = '`+metadataKeyMigrations+`'`)
	require.NoError(t, err)

	var buf bytes.Buffer
	err = Backup(t.Context(), conn.DatabaseConn, &buf)
	require.ErrorContains(t, err, "only knows up to level")
}

func TestTableHistoryMatchesTheMigrations_SQLite(t *testing.T) {
	runTableHistoryMatchesMigrations(t, newSQLiteTestDB)
}

func TestTableHistoryMatchesTheMigrations_Postgres(t *testing.T) {
	runTableHistoryMatchesMigrations(t, newPostgresTestDB)
}

// runTableHistoryMatchesMigrations checks that tablesAtLevel returns the tables and columns a database has after each migration, so tables_gen.go is up to date
func runTableHistoryMatchesMigrations(t *testing.T, newDB func(t *testing.T) *db.DB) {
	t.Helper()

	// These mirror skipTables and skipColumns in gen/main.go, plus the migrations metadata table
	skipTables := map[string]bool{metadataTableName: true, "v2_request_payloads": true}
	skipColumns := map[string]bool{"v2_audit_events.seq": true, "v2_audit_events.xact_id": true}

	for level := 1; level <= latestSchemaLevel; level++ {
		t.Run(fmt.Sprintf("level %d", level), func(t *testing.T) {
			conn := newDB(t)
			err := db.RunMigrationsUpTo(t.Context(), conn, nil, level)
			require.NoError(t, err)

			expected := make(map[string][]string)
			for _, spec := range tablesAtLevel(level) {
				names := spec.columnNames()
				slices.Sort(names)
				expected[spec.name] = names
			}

			actual := make(map[string][]string)
			for _, table := range listTestTables(t, conn) {
				if skipTables[table] {
					continue
				}
				var names []string
				for _, col := range listTestColumns(t, conn, table) {
					if !skipColumns[table+"."+col] {
						names = append(names, col)
					}
				}
				slices.Sort(names)
				actual[table] = names
			}

			require.Equal(t, expected, actual, "run go generate ./internal/db/backup/ to update tables_gen.go")
		})
	}
}

func listTestTables(t *testing.T, conn *db.DB) []string {
	t.Helper()

	query := `SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'`
	if conn.Kind() == db.BackendPostgres {
		query = `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema()`
	}

	return queryTestStrings(t, conn, query)
}

func listTestColumns(t *testing.T, conn *db.DB, table string) []string {
	t.Helper()

	if conn.Kind() == db.BackendPostgres {
		return queryTestStrings(t, conn, `SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1`, table)
	}
	return queryTestStrings(t, conn, `SELECT name FROM pragma_table_info($1)`, table)
}

func queryTestStrings(t *testing.T, conn *db.DB, query string, args ...any) []string {
	t.Helper()

	rows, err := conn.Query(t.Context(), query, args...)
	require.NoError(t, err)
	defer rows.Close()

	var out []string
	for rows.Next() {
		var s string
		err = rows.Scan(&s)
		require.NoError(t, err)
		out = append(out, s)
	}
	err = rows.Err()
	require.NoError(t, err)

	return out
}

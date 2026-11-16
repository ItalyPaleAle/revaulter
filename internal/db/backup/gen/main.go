// gen introspects a SQLite and a Postgres database after each migration to generate tables_gen.go in the parent backup package
// It records the schema level at which every table and column was added and dropped, so a backup can be restored with the schema it was made with
// Run via: TEST_DATABASE_DSN=<dsn> go generate ./internal/db/backup/
package main

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"go/format"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	postgresadapter "github.com/italypaleale/go-sql-utils/adapter/postgres"
	"github.com/jackc/pgx/v5/pgxpool"

	// Blank import for the SQLite driver
	_ "modernc.org/sqlite"
)

// skipTables lists tables intentionally excluded from backups because they hold ephemeral data (request envelopes) that has no value after expiry
var skipTables = map[string]bool{
	"v2_request_payloads": true,
}

// skipColumns lists individual columns excluded from backups, keyed by "table.column"
var skipColumns = map[string]bool{
	"v2_audit_events.seq":     true,
	"v2_audit_events.xact_id": true,
}

// postgresUDTToKind maps Postgres udt_name values (from information_schema) to the columnKind constant used by the backup library
var postgresUDTToKind = map[string]string{
	"bool":    "colKindBool",
	"boolean": "colKindBool",
	"uuid":    "colKindUUID",
	"jsonb":   "colKindJSON",
}

type column struct {
	name string
	kind string // Go constant, e.g. "colKindText"
}

type table struct {
	name    string
	columns []column
	// fkTargets is the set of table names this table has FK references to
	fkTargets map[string]bool
}

// historyEntry records the schema levels a table or column exists at: from addedAt, up to but excluding droppedAt
// droppedAt is 0 while it still exists
type historyEntry struct {
	addedAt   int
	droppedAt int
}

// observe records that the entry exists at the level
func (h *historyEntry) observe(name string, level int) error {
	if h.droppedAt != 0 {
		// The backup format can't describe a name that is dropped and then created again
		return fmt.Errorf("%s was dropped at level %d and created again at level %d, which isn't supported", name, h.droppedAt, level)
	}
	if h.addedAt == 0 {
		h.addedAt = level
	}
	return nil
}

type columnHistory struct {
	historyEntry

	name string
	kind string
}

type tableHistory struct {
	historyEntry

	name    string
	columns []*columnHistory
	// fkTargets is the set of table names this table has FK references to, at any level
	fkTargets map[string]bool
}

// schemaHistory holds every table and column that existed at any schema level
type schemaHistory struct {
	tables map[string]*tableHistory
	// levels is the number of migrations
	levels int
}

//nolint:gocritic
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// The generator is invoked by go:generate from the backup package directory
	sqliteMigrationsDir := filepath.Join("..", "migrations", "sqlite")
	postgresMigrationsDir := filepath.Join("..", "migrations", "postgres")

	// --- SQLite phase: column order + FK graph, after each migration ---
	history, err := introspectSQLite(ctx, sqliteMigrationsDir)
	if err != nil {
		log.Fatalf("SQLite introspection failed: %v", err)
	}

	// --- Postgres phase: precise column types ---
	pgDSN := os.Getenv("TEST_DATABASE_DSN")
	if pgDSN == "" {
		log.Fatalf("TEST_DATABASE_DSN is required - set it to a Postgres DSN for accurate type generation")
	}

	pgTypes, err := introspectPostgres(ctx, pgDSN, postgresMigrationsDir)
	if err != nil {
		log.Fatalf("Postgres introspection failed: %v", err)
	}

	// Merge Postgres type info into the SQLite column list
	mergePostgresTypes(history, pgTypes)

	// --- Topological sort for FK-safe restore order ---
	ordered, err := topoSort(history.tables)
	if err != nil {
		log.Fatalf("topological sort failed: %v", err)
	}

	err = writeGenFile("tables_gen.go", history.levels, ordered)
	if err != nil {
		log.Fatalf("writing tables_gen.go: %v", err)
	}

	log.Printf("generated tables_gen.go with %d tables, at schema level %d", len(ordered), history.levels)
}

// introspectSQLite creates an in-memory SQLite database, applies the migrations one at a time, and returns the tables and columns that exist after each one
func introspectSQLite(ctx context.Context, migrationsDir string) (*schemaHistory, error) {
	db, err := sql.Open("sqlite", "file::memory:?cache=shared")
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	defer db.Close()

	scripts, err := loadSQLScripts(migrationsDir)
	if err != nil {
		return nil, err
	}

	history := &schemaHistory{
		tables: make(map[string]*tableHistory),
		levels: len(scripts),
	}
	for i, script := range scripts {
		_, err = db.ExecContext(ctx, script)
		if err != nil {
			return nil, fmt.Errorf("exec sqlite migration %d: %w", i+1, err)
		}

		tables, err := introspectSQLiteLevel(ctx, db)
		if err != nil {
			return nil, err
		}

		err = history.record(i+1, tables)
		if err != nil {
			return nil, err
		}
	}

	return history, nil
}

// introspectSQLiteLevel returns the application tables in the SQLite database, with their columns and FK targets
func introspectSQLiteLevel(ctx context.Context, db *sql.DB) ([]table, error) {
	// List all application tables (excluding SQLite internals and skip list)
	tableNames, err := sqliteTableNames(ctx, db)
	if err != nil {
		return nil, err
	}

	tables := make([]table, 0, len(tableNames))
	for _, name := range tableNames {
		cols, err := sqliteColumns(ctx, db, name)
		if err != nil {
			return nil, err
		}

		fks, err := sqliteFKTargets(ctx, db, name)
		if err != nil {
			return nil, err
		}

		tables = append(tables, table{
			name:      name,
			columns:   cols,
			fkTargets: fks,
		})
	}

	return tables, nil
}

// record adds the tables and columns that exist at the level to the history, and marks the ones that no longer exist as dropped at the level
func (h *schemaHistory) record(level int, tables []table) error {
	seenTables := make(map[string]bool, len(tables))
	for _, t := range tables {
		seenTables[t.name] = true

		th, ok := h.tables[t.name]
		if !ok {
			th = &tableHistory{
				name:      t.name,
				fkTargets: make(map[string]bool),
			}
			h.tables[t.name] = th
		}
		err := th.observe("table "+t.name, level)
		if err != nil {
			return err
		}
		for target := range t.fkTargets {
			th.fkTargets[target] = true
		}

		// Columns still in the table come first, in the table's current order, followed by the dropped ones
		seenColumns := make(map[string]bool, len(t.columns))
		existing := make(map[string]*columnHistory, len(th.columns))
		for _, ch := range th.columns {
			existing[ch.name] = ch
		}
		columns := make([]*columnHistory, 0, len(th.columns)+len(t.columns))
		for _, c := range t.columns {
			seenColumns[c.name] = true

			ch, ok := existing[c.name]
			if !ok {
				ch = &columnHistory{name: c.name}
			}
			err = ch.observe("column "+t.name+"."+c.name, level)
			if err != nil {
				return err
			}
			ch.kind = c.kind
			columns = append(columns, ch)
		}
		for _, ch := range th.columns {
			if seenColumns[ch.name] {
				continue
			}
			if ch.droppedAt == 0 {
				ch.droppedAt = level
			}
			columns = append(columns, ch)
		}
		th.columns = columns
	}

	for name, th := range h.tables {
		if !seenTables[name] && th.droppedAt == 0 {
			th.droppedAt = level
		}
	}

	return nil
}

func sqliteTableNames(ctx context.Context, db *sql.DB) ([]string, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY rowid`,
	)
	if err != nil {
		return nil, fmt.Errorf("list tables: %w", err)
	}
	defer rows.Close()

	var names []string
	for rows.Next() {
		var name string
		err = rows.Scan(&name)
		if err != nil {
			return nil, err
		}

		// We always skip the metadata table
		if name != "metadata" && !skipTables[name] {
			names = append(names, name)
		}
	}
	return names, rows.Err()
}

func sqliteColumns(ctx context.Context, db *sql.DB, tableName string) ([]column, error) {
	// PRAGMA table_info returns: cid, name, type, notnull, dflt_value, pk
	rows, err := db.QueryContext(ctx, "PRAGMA table_info("+quoteSQLiteIdent(tableName)+")")
	if err != nil {
		return nil, fmt.Errorf("table_info %s: %w", tableName, err)
	}
	defer rows.Close()

	var cols []column
	for rows.Next() {
		var (
			cid       int
			name, typ string
			notnull   int
			dflt      sql.NullString
			pk        int
		)
		err = rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk)
		if err != nil {
			return nil, err
		}

		if skipColumns[tableName+"."+name] {
			continue
		}

		// Map SQLite type affinity to a preliminary columnKind
		// This is overridden by the Postgres introspection when available
		kind := sqliteTypeToKind(typ)
		cols = append(cols, column{name: name, kind: kind})
	}
	return cols, rows.Err()
}

func sqliteFKTargets(ctx context.Context, db *sql.DB, tableName string) (map[string]bool, error) {
	// PRAGMA foreign_key_list returns: id, seq, table, from, to, on_update, on_delete, match
	rows, err := db.QueryContext(ctx, "PRAGMA foreign_key_list("+quoteSQLiteIdent(tableName)+")")
	if err != nil {
		return nil, fmt.Errorf("foreign_key_list %s: %w", tableName, err)
	}
	defer rows.Close()

	targets := make(map[string]bool)
	for rows.Next() {
		var (
			id, seq                     int
			targetTable, fromCol, toCol string
			onUpdate, onDelete, match   string
		)
		err = rows.Scan(&id, &seq, &targetTable, &fromCol, &toCol, &onUpdate, &onDelete, &match)
		if err != nil {
			return nil, err
		}

		targets[targetTable] = true
	}
	return targets, rows.Err()
}

// pgColumnTypes maps tableName → columnName → Postgres udt_name
// A column dropped by a later migration has the type it had when it was last seen
type pgColumnTypes map[string]map[string]string

// introspectPostgres creates a temporary schema in the target Postgres instance, applies the migrations one at a time, and returns a map of column type names
func introspectPostgres(ctx context.Context, dsn string, migrationsDir string) (pgColumnTypes, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse postgres DSN: %w", err)
	}

	schemaName := fmt.Sprintf("gen_backup_%d", time.Now().UnixNano())

	// Create the schema using the base connection (no search_path override yet)
	basePool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect to postgres: %w", err)
	}
	_, err = basePool.Exec(ctx, "CREATE SCHEMA "+schemaName)
	basePool.Close()
	if err != nil {
		return nil, fmt.Errorf("create schema %s: %w", schemaName, err)
	}

	// Always clean up the schema when done
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cleanCfg, err := pgxpool.ParseConfig(dsn)
		if err != nil {
			return
		}

		pool, err := pgxpool.NewWithConfig(cleanCtx, cleanCfg)
		if err != nil {
			return
		}
		defer pool.Close()

		_, _ = pool.Exec(cleanCtx, "DROP SCHEMA IF EXISTS "+schemaName+" CASCADE")
	}()

	// Reconnect with search_path pointing to the fresh schema
	if cfg.ConnConfig.RuntimeParams == nil {
		cfg.ConnConfig.RuntimeParams = make(map[string]string)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schemaName

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect to schema %s: %w", schemaName, err)
	}
	defer pool.Close()

	// Run Postgres migrations, and query the column types after each one
	scripts, err := loadSQLScripts(migrationsDir)
	if err != nil {
		return nil, err
	}

	conn := postgresadapter.AdaptPgxConn(pool)
	result := make(pgColumnTypes)
	for i, script := range scripts {
		_, err = conn.Exec(ctx, script)
		if err != nil {
			return nil, fmt.Errorf("exec postgres migration %d: %w", i+1, err)
		}

		err = queryPostgresColumnTypes(ctx, pool, result)
		if err != nil {
			return nil, err
		}
	}

	return result, nil
}

// queryPostgresColumnTypes adds the type of every column in the current schema to result
func queryPostgresColumnTypes(ctx context.Context, pool *pgxpool.Pool, result pgColumnTypes) error {
	rows, err := pool.Query(ctx, `
		SELECT table_name, column_name, udt_name
		FROM information_schema.columns
		WHERE table_schema = current_schema()
		ORDER BY table_name, ordinal_position`)
	if err != nil {
		return fmt.Errorf("query information_schema: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var tableName, colName, udtName string
		err = rows.Scan(&tableName, &colName, &udtName)
		if err != nil {
			return err
		}
		if result[tableName] == nil {
			result[tableName] = make(map[string]string)
		}
		result[tableName][colName] = udtName
	}
	return rows.Err()
}

// mergePostgresTypes replaces the preliminary column kinds with accurate ones derived from the Postgres information_schema
func mergePostgresTypes(history *schemaHistory, pgTypes pgColumnTypes) {
	for tableName, t := range history.tables {
		pgCols, ok := pgTypes[tableName]
		if !ok {
			continue
		}
		for i, col := range t.columns {
			udtName, ok := pgCols[col.name]
			if !ok {
				continue
			}
			kind, ok := postgresUDTToKind[udtName]
			if ok {
				t.columns[i].kind = kind
			}
		}
	}
}

// topoSort returns the tables in an order where every table's FK dependencies appear before it
// Tables are visited in alphabetical order so the output is deterministic across runs
func topoSort(tables map[string]*tableHistory) ([]*tableHistory, error) {
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(tables))
	result := make([]*tableHistory, 0, len(tables))

	// Collect names and sort for deterministic output
	names := make([]string, 0, len(tables))
	for name := range tables {
		names = append(names, name)
	}
	sort.Strings(names)

	var visit func(name string) error
	visit = func(name string) error {
		switch state[name] {
		case visited:
			return nil
		case visiting:
			return fmt.Errorf("cyclic FK dependency involving table %q", name)
		}
		state[name] = visiting

		t, ok := tables[name]
		if !ok {
			// The FK target is a skipped table, such as v2_request_payloads, so skip it
			state[name] = visited
			return nil
		}

		// Visit FK dependencies first, in alphabetical order
		depNames := make([]string, 0, len(t.fkTargets))
		for dep := range t.fkTargets {
			depNames = append(depNames, dep)
		}

		sort.Strings(depNames)

		for _, dep := range depNames {
			err := visit(dep)
			if err != nil {
				return err
			}
		}

		state[name] = visited
		result = append(result, t)

		return nil
	}

	for _, name := range names {
		err := visit(name)
		if err != nil {
			return nil, err
		}
	}

	return result, nil
}

// loadSQLScripts reads all *.sql files from dir in sorted order
func loadSQLScripts(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read dir %s: %w", dir, err)
	}

	var scripts []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}

		data, err := fs.ReadFile(os.DirFS(dir), e.Name())
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", e.Name(), err)
		}

		s := strings.TrimSpace(string(data))
		if s != "" {
			scripts = append(scripts, s)
		}
	}
	return scripts, nil
}

// sqliteTypeToKind maps a SQLite column type affinity to a preliminary columnKind that Postgres introspection will refine
func sqliteTypeToKind(typ string) string {
	switch strings.ToUpper(typ) {
	case "BOOLEAN":
		return "colKindBool"
	default:
		return "colKindText"
	}
}

// quoteSQLiteIdent wraps an identifier in double-quotes for use in PRAGMA statements
func quoteSQLiteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// writeGenFile writes the generated Go source to path
func writeGenFile(path string, levels int, tables []*tableHistory) error {
	var buf bytes.Buffer

	fmt.Fprintln(&buf, "// Code generated by go generate; DO NOT EDIT.")
	fmt.Fprintln(&buf, "// Regenerate with: go generate ./internal/db/backup/")
	fmt.Fprintln(&buf)
	fmt.Fprintln(&buf, "package backup")
	fmt.Fprintln(&buf)
	fmt.Fprintln(&buf, "// latestSchemaLevel is the schema level after every migration bundled with the binary")
	fmt.Fprintf(&buf, "const latestSchemaLevel = %d\n", levels)
	fmt.Fprintln(&buf)
	fmt.Fprintln(&buf, "// tableHistory lists every persistent table included in a backup, with every column it had at any schema level, in FK-safe restore order")
	fmt.Fprintln(&buf, "// Use tablesAtLevel to get the tables and columns of one schema level")
	fmt.Fprintln(&buf, "var tableHistory = []tableSpec{")

	for _, t := range tables {
		fmt.Fprintf(&buf, "\t{\n")
		fmt.Fprintf(&buf, "\t\tname: %q,\n", t.name)
		fmt.Fprintf(&buf, "\t\tlevels: %s,\n", levelRange(t.historyEntry))
		fmt.Fprintf(&buf, "\t\tcolumns: []columnSpec{\n")
		for _, c := range t.columns {
			fmt.Fprintf(&buf, "\t\t\t{name: %q, kind: %s, levels: %s},\n", c.name, c.kind, levelRange(c.historyEntry))
		}
		fmt.Fprintf(&buf, "\t\t},\n")
		fmt.Fprintf(&buf, "\t},\n")
	}

	fmt.Fprintln(&buf, "}")

	formatted, err := format.Source(buf.Bytes())
	if err != nil {
		// #nosec G306 - Permissions 0644 are desirable here
		_ = os.WriteFile(path, buf.Bytes(), 0o644)
		return fmt.Errorf("formatting generated source: %w\nraw output written for debugging", err)
	}

	// #nosec G306 - Permissions 0644 are desirable here
	err = os.WriteFile(path, formatted, 0o644)
	if err != nil {
		return err
	}

	return nil
}

// levelRange returns the Go source of the schemaLevels value for the entry
func levelRange(h historyEntry) string {
	if h.droppedAt == 0 {
		return fmt.Sprintf("schemaLevels{addedAt: %d}", h.addedAt)
	}
	return fmt.Sprintf("schemaLevels{addedAt: %d, droppedAt: %d}", h.addedAt, h.droppedAt)
}

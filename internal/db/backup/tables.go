package backup

import (
	"github.com/italypaleale/revaulter/internal/db"
)

// columnKind describes the semantic type of a column for cross-database portability
type columnKind uint8

const (
	colKindText columnKind = iota // TEXT / string (default)
	colKindBool                   // BOOLEAN (SQLite stores as INTEGER 0/1)
	colKindUUID                   // UUID (Postgres uses native uuid type)
	colKindJSON                   // JSON/JSONB (Postgres uses jsonb type)
)

// schemaLevels is the range of schema levels a table or column exists at: from addedAt, up to but excluding droppedAt
// droppedAt is 0 for tables and columns that still exist
type schemaLevels struct {
	addedAt   int
	droppedAt int
}

// existsAt reports whether the table or column exists at the schema level
func (l schemaLevels) existsAt(level int) bool {
	return level >= l.addedAt && (l.droppedAt == 0 || level < l.droppedAt)
}

type columnSpec struct {
	name   string
	kind   columnKind
	levels schemaLevels
}

type tableSpec struct {
	name    string
	columns []columnSpec
	levels  schemaLevels
}

// tablesAtLevel returns the tables and columns of the schema at the level, in FK-safe restore order
// Restoring a backup made at an older level must use that level's schema: the backup has the columns the database had then, including ones later migrations dropped, and the migrations after that level transform the restored data
func tablesAtLevel(level int) []tableSpec {
	tables := make([]tableSpec, 0, len(tableHistory))
	for _, t := range tableHistory {
		if !t.levels.existsAt(level) {
			continue
		}

		columns := make([]columnSpec, 0, len(t.columns))
		for _, c := range t.columns {
			if c.levels.existsAt(level) {
				columns = append(columns, c)
			}
		}

		tables = append(tables, tableSpec{
			name:    t.name,
			columns: columns,
			levels:  t.levels,
		})
	}

	return tables
}

// rowFilter narrows which rows of a table are included in a backup
type rowFilter struct {
	where string
	args  []any
}

// rowFilters lists the tables that are backed up in part rather than in full, keyed by table name
var rowFilters = map[string]rowFilter{
	// Ignore the audit log cursor from the KV table
	"v2_kv": {
		where: "key <> $1",
		args:  []any{db.AuditStreamCursorKey},
	},
}

// columnNames returns just the name slice for a table spec
func (t tableSpec) columnNames() []string {
	names := make([]string, len(t.columns))
	for i, c := range t.columns {
		names[i] = c.name
	}
	return names
}

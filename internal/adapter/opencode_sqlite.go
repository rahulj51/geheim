package adapter

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go driver, no CGO
)

// scannableTables enumerates which tables and columns to scan in
// opencode.db. Only TEXT columns that hold full message/part payloads
// are included — stripped down columns (slugs, IDs, timestamps) are
// not worth the regex passes.
//
// Each entry treats one (table, column) pair. The same table may appear
// multiple times if it has more than one scannable column.
//
// idCol must be a single column for redact to be possible; composite
// keys (todo's session_id+position) are scan-only and excluded from
// redact via Redactable=false.
// init verifies the scannable-tables catalog at startup. Catches a
// malformed catalog entry (typo, dropped flag, non-identifier in a
// redactable row's idCol) before it can produce a runtime SQL error or
// — worse — a SQL injection via a maintainer's mistake. The catalog is
// constant data, so any failure here is a programming error and a
// panic is appropriate.
func init() {
	for _, t := range scannableTables {
		if !validIdentForCatalog(t.table) {
			panic("scannableTables: bad table " + t.table)
		}
		if !validIdentForCatalog(t.column) {
			panic("scannableTables: bad column " + t.column)
		}
		if !validIdentForCatalog(t.sessionCol) {
			panic("scannableTables: bad sessionCol " + t.sessionCol)
		}
		if t.Redactable && !validIdentForCatalog(t.idCol) {
			panic("scannableTables: redactable row has non-identifier idCol " + t.idCol)
		}
	}
}

// validIdentForCatalog mirrors action.validIdent without the import
// cycle. ASCII letters, digits, underscore only.
func validIdentForCatalog(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= 'A' && r <= 'Z':
		case r >= '0' && r <= '9':
		case r == '_':
		default:
			return false
		}
	}
	return true
}

var scannableTables = []struct {
	table      string
	column     string
	timeCol    string // column used for mtime; empty falls back to time.Now()
	idCol      string
	sessionCol string // column whose value identifies the owning session
	Redactable bool   // false = scan-only, no UPDATE supported
}{
	{table: "message", column: "data", timeCol: "time_updated", idCol: "id", sessionCol: "session_id", Redactable: true},
	{table: "part", column: "data", timeCol: "time_updated", idCol: "id", sessionCol: "session_id", Redactable: true},
	{table: "session", column: "title", timeCol: "time_updated", idCol: "id", sessionCol: "id", Redactable: true},
	{table: "session", column: "summary_diffs", timeCol: "time_updated", idCol: "id", sessionCol: "id", Redactable: true},
	{table: "session", column: "revert", timeCol: "time_updated", idCol: "id", sessionCol: "id", Redactable: true},
	{table: "todo", column: "content", timeCol: "time_updated", idCol: "session_id||':'||position", sessionCol: "session_id", Redactable: false},
	{table: "permission", column: "data", timeCol: "time_updated", idCol: "project_id", sessionCol: "project_id", Redactable: true},
}

// discoverSQLite enumerates rows of interest in opencode.db as Artifacts.
// Each artifact carries a synthetic Path of the form
// "db:<table>.<column>[<row-id>]" so output and audit logs can identify
// the row uniquely without leaking content.
//
// The connection is opened in read-only mode (?mode=ro) and uses the
// existing WAL file. We never write in v0.2's scan path.
func discoverSQLite(ctx context.Context, dbPath string) ([]Artifact, error) {
	dsn := "file:" + dbPath + "?mode=ro&_pragma=busy_timeout(200)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open opencode.db: %w", err)
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("ping opencode.db: %w", err)
	}

	var arts []Artifact
	for _, t := range scannableTables {
		select {
		case <-ctx.Done():
			return arts, ctx.Err()
		default:
		}

		// Only request length() of the payload column so the discover
		// pass stays fast. Content is fetched lazily by Open(). The
		// timeCol is converted to seconds-since-epoch — opencode stores
		// it as integer milliseconds.
		query := fmt.Sprintf(
			"SELECT %s, %s, length(%s), COALESCE(%s, 0) FROM %s",
			t.idCol, t.sessionCol, t.column, t.timeCol, t.table,
		)
		rows, err := db.QueryContext(ctx, query)
		if err != nil {
			// Table or column might not exist on older opencode versions.
			// Skip silently.
			continue
		}
		for rows.Next() {
			var (
				id        string
				session   string
				byteLen   int64
				updatedMS int64
			)
			if err := rows.Scan(&id, &session, &byteLen, &updatedMS); err != nil {
				continue
			}
			if byteLen == 0 {
				continue
			}
			mtime := time.Unix(0, updatedMS*int64(time.Millisecond))
			arts = append(arts, Artifact{
				Tool:    opencodeName,
				Path:    fmt.Sprintf("db:%s.%s[%s]", t.table, t.column, id),
				Format:  FormatSQLite,
				Mtime:   mtime,
				Bytes:   byteLen,
				Session: session,
				Extras: &SQLiteRowExtras{
					DBPath:     dbPath,
					Table:      t.table,
					Column:     t.column,
					IDCol:      idColForUpdate(t.table),
					RowID:      id,
					Redactable: t.Redactable,
				},
			})
		}
		rows.Close()
	}
	return arts, nil
}

// idColForUpdate returns the simple primary-key column name suitable
// for "WHERE <col> = ?" UPDATE statements. The scan-time idCol may be
// a composite expression (e.g. todo's "session_id||':'||position") to
// give a unique row identifier for output, but UPDATE needs a real
// column name. Scan-only tables (todo) keep their composite expression
// for their Path string while UPDATE is rejected via Redactable=false.
func idColForUpdate(table string) string {
	switch table {
	case "permission":
		return "project_id"
	case "todo":
		// Composite primary key — see Redactable note in scannableTables.
		return "session_id"
	default:
		return "id"
	}
}

// deleteSQLiteRow removes a single row identified by its IDCol. Used
// by Adapter.Delete for one-off deletions; the cli/delete path batches
// DELETEs per database for efficiency.
func deleteSQLiteRow(ctx context.Context, e *SQLiteRowExtras) error {
	if e.Table == "todo" {
		// Composite key — skip rather than guess.
		return fmt.Errorf("opencode delete %s: composite-key tables unsupported", e.Table)
	}
	dsn := "file:" + e.DBPath + "?_pragma=busy_timeout(2000)&_pragma=secure_delete(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	idCol := e.IDCol
	if idCol == "" {
		idCol = "id"
	}
	q := fmt.Sprintf("DELETE FROM %s WHERE %s = ?", e.Table, idCol)
	_, err = db.ExecContext(ctx, q, e.RowID)
	return err
}

// readSQLiteRow fetches the cell content for a SQLite artifact and
// returns it as an io.ReadCloser. Opens a fresh read-only connection
// per row — fine for v0.2 throughput; switch to a shared connection
// pool if scanning becomes the bottleneck.
func readSQLiteRow(ctx context.Context, e *SQLiteRowExtras) (io.ReadCloser, error) {
	// todo uses a composite primary key; we can scan its content but
	// not look it up by single column. Skip lookup for now.
	if e.Table == "todo" {
		return io.NopCloser(strings.NewReader("")), nil
	}

	dsn := "file:" + e.DBPath + "?mode=ro&_pragma=busy_timeout(200)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	idCol := e.IDCol
	if idCol == "" {
		idCol = "id"
	}
	q := fmt.Sprintf("SELECT %s FROM %s WHERE %s = ?", e.Column, e.Table, idCol)
	row := db.QueryRowContext(ctx, q, e.RowID)
	var content string
	if err := row.Scan(&content); err != nil {
		db.Close()
		if err == sql.ErrNoRows {
			return io.NopCloser(strings.NewReader("")), nil
		}
		return nil, err
	}
	db.Close()
	return io.NopCloser(bytes.NewReader([]byte(content))), nil
}

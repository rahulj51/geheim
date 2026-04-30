package action

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	_ "modernc.org/sqlite"
)

// SQLiteEdit names one SQLite cell to redact along with the bytes to
// write back. The new content is the result of running ApplyRedactions
// over the original cell value.
type SQLiteEdit struct {
	Table   string
	Column  string
	IDCol   string // primary-key column name, e.g. "id" or "project_id"
	RowID   string
	NewData []byte
}

// RedactSQLiteRows applies a batch of cell edits inside a single
// transaction. On any error the transaction is rolled back, leaving the
// database byte-identical to its pre-redact state.
//
// Connection-level pragmas:
//
//   - busy_timeout=2000  — give running readers (the OpenCode TUI does
//     read-only queries against the WAL even when idle) time to release
//     their snapshot before we start mutating
//   - secure_delete=ON   — overwrite freed pages with zeros so the old
//     plaintext is not retrievable from the .db file. Without this,
//     UPDATE just marks the page free; the original bytes linger
//     until something else writes to that page.
//
// After the commit, VACUUM rewrites the database file. This drops any
// remaining freelist pages (belt-and-braces given secure_delete) and
// shrinks the file to the new content size. VACUUM acquires an
// exclusive lock briefly; running OpenCode would have to wait.
func RedactSQLiteRows(ctx context.Context, dbPath string, edits []SQLiteEdit) error {
	if len(edits) == 0 {
		return nil
	}

	dsn := "file:" + dbPath + "?_pragma=busy_timeout(2000)&_pragma=secure_delete(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return fmt.Errorf("open %s: %w", dbPath, err)
	}
	defer db.Close()

	tx, err := db.BeginTx(ctx, &sql.TxOptions{})
	if err != nil {
		return fmt.Errorf("begin tx: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	for _, e := range edits {
		if !validIdent(e.Table) || !validIdent(e.Column) || !validIdent(e.IDCol) {
			return fmt.Errorf("rejecting non-identifier in %s.%s by %s", e.Table, e.Column, e.IDCol)
		}
		q := fmt.Sprintf("UPDATE %s SET %s = ? WHERE %s = ?", e.Table, e.Column, e.IDCol)
		// Bind as []byte so BLOB columns round-trip cleanly. modernc/sqlite
		// binds Go strings as TEXT and []byte as BLOB; the latter preserves
		// non-UTF8 bytes if OpenCode ever stores binary data in the
		// scanned columns. For TEXT columns the result is identical.
		if _, err := tx.ExecContext(ctx, q, e.NewData, e.RowID); err != nil {
			return fmt.Errorf("update %s[%s]: %w", e.Table, e.RowID, err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	committed = true

	// VACUUM cannot run inside a transaction. It briefly takes an
	// exclusive lock; recoverable in normal operation.
	if _, err := db.ExecContext(ctx, "VACUUM"); err != nil {
		// VACUUM failure is annoying but not fatal — the data is already
		// redacted. Surface a wrapped error so the caller can log it.
		return fmt.Errorf("post-redact vacuum: %w", err)
	}
	return nil
}

// ReadSQLiteCell fetches a single cell value. Used by the redact path
// to read the current contents before computing the new bytes.
func ReadSQLiteCell(ctx context.Context, dbPath, table, column, idCol, rowID string) ([]byte, error) {
	if !validIdent(table) || !validIdent(column) || !validIdent(idCol) {
		return nil, fmt.Errorf("rejecting non-identifier in %s.%s by %s", table, column, idCol)
	}
	dsn := "file:" + dbPath + "?mode=ro&_pragma=busy_timeout(500)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	q := fmt.Sprintf("SELECT %s FROM %s WHERE %s = ?", column, table, idCol)
	var v string
	if err := db.QueryRowContext(ctx, q, rowID).Scan(&v); err != nil {
		return nil, err
	}
	return []byte(v), nil
}

// SessionDelete describes a whole-session removal in one .db file.
// Each entry deletes every row in <table> whose <sessionCol> equals
// SessionID. The cli/delete path collapses many findings into a small
// number of these so the transaction stays compact.
type SessionDelete struct {
	Table      string
	SessionCol string
	SessionID  string
}

// DeleteSQLiteSessions runs a batch of session-scoped DELETE statements
// inside a single transaction. secure_delete=ON ensures freed pages
// are zeroed before reuse; VACUUM after commit shrinks the file.
func DeleteSQLiteSessions(ctx context.Context, dbPath string, deletes []SessionDelete) error {
	if len(deletes) == 0 {
		return nil
	}
	dsn := "file:" + dbPath + "?_pragma=busy_timeout(2000)&_pragma=secure_delete(ON)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return err
	}
	defer db.Close()

	tx, err := db.BeginTx(ctx, &sql.TxOptions{})
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	for _, d := range deletes {
		if !validIdent(d.Table) || !validIdent(d.SessionCol) {
			return fmt.Errorf("rejecting non-identifier in %s.%s", d.Table, d.SessionCol)
		}
		q := fmt.Sprintf("DELETE FROM %s WHERE %s = ?", d.Table, d.SessionCol)
		if _, err := tx.ExecContext(ctx, q, d.SessionID); err != nil {
			return fmt.Errorf("delete %s where %s=%s: %w", d.Table, d.SessionCol, d.SessionID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	if _, err := db.ExecContext(ctx, "VACUUM"); err != nil {
		return fmt.Errorf("post-delete vacuum: %w", err)
	}
	return nil
}

// validIdent enforces a conservative SQL-identifier whitelist. Table /
// column / idCol values reach this code from our own scannableTables
// catalog, never from user input, but the check is cheap and makes the
// dynamic-SQL surface auditable.
func validIdent(s string) bool {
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
	return !strings.ContainsAny(s, ";'\"`")
}

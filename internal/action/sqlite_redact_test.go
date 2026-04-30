package action

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// buildTestDB creates a synthetic message table with a few rows
// containing realistic-looking secrets. Returns the dbPath.
func buildTestDB(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE message (id TEXT PRIMARY KEY, data TEXT)`); err != nil {
		t.Fatal(err)
	}
	rows := map[string]string{
		"msg_1": `{"text":"key sk-Kp9zR3xT7vN2bL5mQ8wY1jH6cF4dG0eE9iU2qS7o here"}`,
		"msg_2": `{"text":"plain hello world, no secret"}`,
		"msg_3": `{"text":"AKIA3X9KQR7WEZL2VBNT in env"}`,
	}
	for id, data := range rows {
		if _, err := db.Exec(`INSERT INTO message(id, data) VALUES (?, ?)`, id, data); err != nil {
			t.Fatal(err)
		}
	}
	return dbPath
}

func TestSQLiteRedactBasic(t *testing.T) {
	ctx := context.Background()
	dbPath := buildTestDB(t)

	// Replace msg_1's data with a redacted version.
	original, err := ReadSQLiteCell(ctx, dbPath, "message", "data", "id", "msg_1")
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(original), "sk-Kp9zR3xT7vN2bL5mQ8wY1jH6cF4dG0eE9iU2qS7o") {
		t.Fatalf("test setup invalid: %s", original)
	}

	matches := []Match{
		{Offset: int64(strings.Index(string(original), "sk-")), Length: len("sk-Kp9zR3xT7vN2bL5mQ8wY1jH6cF4dG0eE9iU2qS7o"), Rule: "openai-key"},
	}
	newBytes := ApplyRedactions(original, matches)

	edits := []SQLiteEdit{
		{Table: "message", Column: "data", IDCol: "id", RowID: "msg_1", NewData: newBytes},
	}
	if err := RedactSQLiteRows(ctx, dbPath, edits); err != nil {
		t.Fatalf("redact: %v", err)
	}

	got, err := ReadSQLiteCell(ctx, dbPath, "message", "data", "id", "msg_1")
	if err != nil {
		t.Fatalf("post-read: %v", err)
	}
	if strings.Contains(string(got), "sk-Kp9zR3xT7vN2bL5mQ8wY1jH6cF4dG0eE9iU2qS7o") {
		t.Fatalf("secret survived redact: %s", got)
	}
	if !strings.Contains(string(got), "<<GEHEIM:REDACTED:") {
		t.Fatalf("expected redact token, got: %s", got)
	}

	// Other rows untouched.
	if v, _ := ReadSQLiteCell(ctx, dbPath, "message", "data", "id", "msg_2"); !strings.Contains(string(v), "no secret") {
		t.Fatalf("msg_2 corrupted: %s", v)
	}
}

func TestSQLiteRedactRejectsBadIdentifier(t *testing.T) {
	ctx := context.Background()
	dbPath := buildTestDB(t)
	edits := []SQLiteEdit{
		{Table: "message; DROP TABLE message", Column: "data", IDCol: "id", RowID: "msg_1", NewData: []byte("x")},
	}
	if err := RedactSQLiteRows(ctx, dbPath, edits); err == nil {
		t.Fatal("expected rejection of unsafe identifier")
	}

	// Verify table still exists with all rows.
	db, _ := sql.Open("sqlite", "file:"+dbPath+"?mode=ro")
	defer db.Close()
	var n int
	if err := db.QueryRow("SELECT COUNT(*) FROM message").Scan(&n); err != nil {
		t.Fatalf("table missing: %v", err)
	}
	if n != 3 {
		t.Fatalf("expected 3 rows, got %d", n)
	}
}

func TestSQLiteRedactBatchAtomicity(t *testing.T) {
	ctx := context.Background()
	dbPath := buildTestDB(t)
	edits := []SQLiteEdit{
		{Table: "message", Column: "data", IDCol: "id", RowID: "msg_1", NewData: []byte("redacted-1")},
		{Table: "message", Column: "data", IDCol: "id", RowID: "msg_3", NewData: []byte("redacted-3")},
	}
	if err := RedactSQLiteRows(ctx, dbPath, edits); err != nil {
		t.Fatalf("batch: %v", err)
	}
	for _, id := range []string{"msg_1", "msg_3"} {
		v, _ := ReadSQLiteCell(ctx, dbPath, "message", "data", "id", id)
		if !strings.HasPrefix(string(v), "redacted-") {
			t.Fatalf("%s not updated: %s", id, v)
		}
	}
	// Untouched row still original.
	v, _ := ReadSQLiteCell(ctx, dbPath, "message", "data", "id", "msg_2")
	if !strings.Contains(string(v), "no secret") {
		t.Fatalf("msg_2 corrupted: %s", v)
	}
}

func TestSQLiteRedactEmpty(t *testing.T) {
	ctx := context.Background()
	dbPath := buildTestDB(t)
	if err := RedactSQLiteRows(ctx, dbPath, nil); err != nil {
		t.Fatalf("empty edits should noop: %v", err)
	}
}

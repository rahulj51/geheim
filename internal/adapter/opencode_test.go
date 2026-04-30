package adapter

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

// buildOpenCodeFixture creates a synthetic ~/.local/share/opencode-shaped
// directory: a SQLite db with the canonical opencode tables plus some
// JSON storage files, so the adapter can be exercised end-to-end
// without touching the user's real machine.
func buildOpenCodeFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()

	mustWrite(t, filepath.Join(root, "auth.json"), `{}`)
	mustWrite(t, filepath.Join(root, "storage", "session", "phash", "ses_a.json"), `{"id":"ses_a"}`)
	mustWrite(t, filepath.Join(root, "storage", "message", "ses_a", "msg_a.json"), `{"id":"msg_a"}`)
	mustWrite(t, filepath.Join(root, "storage", "part", "ses_a", "part_a.json"), `{"id":"part_a"}`)

	dbPath := filepath.Join(root, "opencode.db")
	db, err := sql.Open("sqlite", "file:"+dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	stmts := []string{
		`CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_updated INTEGER, data TEXT)`,
		`CREATE TABLE part (id TEXT PRIMARY KEY, message_id TEXT, session_id TEXT, time_updated INTEGER, data TEXT)`,
		`CREATE TABLE session (id TEXT PRIMARY KEY, time_updated INTEGER, title TEXT, summary_diffs TEXT, revert TEXT)`,
		`CREATE TABLE todo (session_id TEXT, position INTEGER, time_updated INTEGER, content TEXT, PRIMARY KEY (session_id, position))`,
		`CREATE TABLE permission (project_id TEXT PRIMARY KEY, time_updated INTEGER, data TEXT)`,
		`INSERT INTO message VALUES ('msg_db1', 'ses_db', 1700000000000, 'cell-data-1')`,
		`INSERT INTO session VALUES ('ses_db', 1700000000000, 'A title', '', '')`,
	}
	for _, s := range stmts {
		if _, err := db.Exec(s); err != nil {
			t.Fatalf("seed: %v: %v", s, err)
		}
	}
	return root
}

func TestOpenCodeDiscoverFilesAndSQLite(t *testing.T) {
	root := buildOpenCodeFixture(t)
	a := NewOpenCode(root)
	if !a.Detected() {
		t.Fatal("expected Detected=true")
	}
	arts, err := a.Discover(context.Background(), Filter{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	var (
		jsonCount   int
		sqliteCount int
	)
	for _, art := range arts {
		switch art.Format {
		case FormatJSON:
			jsonCount++
		case FormatSQLite:
			sqliteCount++
			extras, ok := art.Extras.(*SQLiteRowExtras)
			if !ok {
				t.Fatalf("FormatSQLite missing extras: %s", art.Path)
			}
			if extras.DBPath == "" || extras.Table == "" {
				t.Fatalf("incomplete extras: %+v", extras)
			}
		}
	}
	if jsonCount == 0 {
		t.Errorf("expected JSON storage artifacts, got 0")
	}
	if sqliteCount == 0 {
		t.Errorf("expected SQLite-row artifacts, got 0")
	}
}

func TestOpenCodeOpenSQLiteRow(t *testing.T) {
	root := buildOpenCodeFixture(t)
	a := NewOpenCode(root)
	arts, err := a.Discover(context.Background(), Filter{})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, art := range arts {
		if art.Format != FormatSQLite {
			continue
		}
		extras := art.Extras.(*SQLiteRowExtras)
		if extras.Table != "message" || extras.RowID != "msg_db1" {
			continue
		}
		rc, err := a.Open(art)
		if err != nil {
			t.Fatalf("open sqlite row: %v", err)
		}
		defer rc.Close()
		buf := make([]byte, 64)
		n, _ := rc.Read(buf)
		if string(buf[:n]) != "cell-data-1" {
			t.Fatalf("got %q, want cell-data-1", buf[:n])
		}
		found = true
	}
	if !found {
		t.Fatal("did not find seeded message row")
	}
}

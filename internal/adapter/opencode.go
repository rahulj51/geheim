package adapter

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// opencodeDBFile is the relative path of the SQLite database under root.
const opencodeDBFile = "opencode.db"

const (
	opencodeName    = "opencode"
	opencodeEnvVar  = "XDG_DATA_HOME"
	opencodeProcess = "opencode"
)

var opencodeMarkers = []string{"opencode.db", "storage"}

type opencodeAdapter struct {
	root string
}

func NewOpenCode(override string) Adapter {
	def := filepath.Join(xdgDataHome(), "opencode")
	if override == "" && os.Getenv(opencodeEnvVar) == "" {
		// xdgDataHome already resolved env or default; keep that as the root.
		return &opencodeAdapter{root: def}
	}
	if override != "" {
		return &opencodeAdapter{root: override}
	}
	// XDG_DATA_HOME set but pointing somewhere else.
	return &opencodeAdapter{root: def}
}

func (o *opencodeAdapter) Name() string   { return opencodeName }
func (o *opencodeAdapter) Root() string   { return o.root }
func (o *opencodeAdapter) EnvVar() string { return opencodeEnvVar }

func (o *opencodeAdapter) Detected() bool { return markerExists(o.root, opencodeMarkers) }

func (o *opencodeAdapter) IsLive() (bool, error) { return processRunning(opencodeProcess) }

func (o *opencodeAdapter) Discover(ctx context.Context, f Filter) ([]Artifact, error) {
	if !o.Detected() {
		return nil, nil
	}
	now := f.Now
	if now.IsZero() {
		now = time.Now()
	}
	_ = now

	var arts []Artifact

	// JSON storage tree. SQLite scan ships in v0.2.
	storageRoot := filepath.Join(o.root, "storage")
	subdirs := []string{"session", "message", "part", "session_diff"}
	for _, sub := range subdirs {
		dir := filepath.Join(storageRoot, sub)
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				if os.IsNotExist(err) {
					return fs.SkipAll
				}
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(path, ".json") {
				return nil
			}
			info, ierr := d.Info()
			if ierr != nil {
				return nil
			}
			arts = append(arts, Artifact{
				Tool:    opencodeName,
				Path:    path,
				Format:  FormatJSON,
				Mtime:   info.ModTime(),
				Bytes:   info.Size(),
				Session: opencodeSession(path),
			})
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			return arts, fmt.Errorf("opencode walk %s: %w", sub, err)
		}
	}

	// SQLite scan: opencode duplicates session content between the
	// JSON tree above and opencode.db. The DB tends to be more
	// complete (newer sessions only persist to the DB), so without
	// this pass we miss real findings.
	dbPath := filepath.Join(o.root, opencodeDBFile)
	if _, err := os.Stat(dbPath); err == nil {
		dbArts, dberr := discoverSQLite(ctx, dbPath)
		if dberr != nil {
			return arts, fmt.Errorf("opencode sqlite: %w", dberr)
		}
		arts = append(arts, dbArts...)
	}

	// snapshot blob handling lands in v0.3.

	return arts, nil
}

func (o *opencodeAdapter) Open(a Artifact) (io.ReadCloser, error) {
	if a.Format == FormatSQLite {
		extras, ok := a.Extras.(*SQLiteRowExtras)
		if !ok {
			return nil, fmt.Errorf("sqlite artifact missing extras: %s", a.Path)
		}
		return readSQLiteRow(context.Background(), extras)
	}
	return os.Open(a.Path)
}

// Rewrite is implemented at the cli/redact layer for SQLite rows so
// the entire transaction can batch across many artifacts. The Adapter
// API stays a thin shim.
func (o *opencodeAdapter) Rewrite(a Artifact, edits []Edit) error {
	return fmt.Errorf("opencode rewrite: handled at redact layer")
}

// Delete removes a single OpenCode artifact. For file-backed JSON
// artifacts the file is unlinked; for SQLite rows the redact-layer's
// session-aware delete path is preferred (it batches DELETE statements
// per session). This implementation is correct for one-off use but
// inefficient for whole-session deletes — the cli/delete command does
// the batched form.
func (o *opencodeAdapter) Delete(a Artifact) error {
	if a.Format == FormatSQLite {
		extras, ok := a.Extras.(*SQLiteRowExtras)
		if !ok || extras == nil {
			return fmt.Errorf("opencode sqlite delete: missing extras")
		}
		return deleteSQLiteRow(context.Background(), extras)
	}
	if err := os.Remove(a.Path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("opencode delete %s: %w", a.Path, err)
	}
	return nil
}

// opencodeSession extracts the ses_* identifier from a storage path.
// storage/message/<sesID>/msg_X.json or storage/session/<projHash>/ses_X.json.
func opencodeSession(p string) string {
	parts := strings.Split(p, string(filepath.Separator))
	for _, part := range parts {
		if strings.HasPrefix(part, "ses_") {
			return strings.TrimSuffix(part, ".json")
		}
	}
	// Fall back to file basename.
	return strings.TrimSuffix(filepath.Base(p), ".json")
}

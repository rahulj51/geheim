// Package adapter defines the agent-storage abstraction.
//
// Each supported tool (Claude Code, Codex, OpenCode, Pi) implements
// Adapter. The CLI iterates registered adapters via Registry.
package adapter

import (
	"context"
	"io"
	"time"
)

type ArtifactFormat string

const (
	FormatJSONL  ArtifactFormat = "jsonl"
	FormatJSON   ArtifactFormat = "json"
	FormatSQLite ArtifactFormat = "sqlite-row"
	FormatText   ArtifactFormat = "text"
	FormatBlob   ArtifactFormat = "blob"
)

// SQLiteRowExtras carries the database/table/column/row-id metadata for
// FormatSQLite artifacts. Stored alongside the synthetic Path in
// Artifact.Extras so v0.2 redact can target the row precisely.
//
// Redactable is false for tables whose primary key is a composite
// expression (todo: session_id+position). Scan still emits findings
// for those rows, but redact will not touch them.
type SQLiteRowExtras struct {
	DBPath     string
	Table      string
	Column     string
	IDCol      string
	RowID      string
	Redactable bool
}

// Artifact identifies one scannable unit of agent storage.
//
// Path is filesystem path for file-backed artifacts and a synthetic
// "db:<table>[<id>]" string for SQLite rows. Session groups artifacts that
// belong to the same conversation; deletion in v0.3 acts at session
// granularity.
type Artifact struct {
	Tool    string
	Path    string
	Format  ArtifactFormat
	Mtime   time.Time
	Bytes   int64
	Session string

	// Extras carries format-specific metadata. For FormatSQLite this is a
	// SQLiteRowExtras pointer so the scanner can synthesize a reader and
	// the redact path can target the row precisely. For file-backed
	// artifacts this stays nil.
	Extras any
}

// Filter narrows discovery and scan results.
type Filter struct {
	OlderThan time.Duration
	Now       time.Time // injected for deterministic tests; zero = time.Now()
}

// Edit is a single substitution to apply during redact.
type Edit struct {
	ByteOffset int64
	Length     int
	Replace    []byte
	Rule       string
	SHA8       string
}

// Adapter is the per-tool plugin. v0.1 implementations only need
// Discover, Open, and IsLive.
type Adapter interface {
	Name() string

	// Detected returns true when this tool's storage is present on disk.
	Detected() bool

	// Root returns the resolved root directory; empty if not detected.
	Root() string

	// EnvVar returns the env var name used for override (empty if none).
	EnvVar() string

	// Discover lists artifacts subject to filter.
	Discover(ctx context.Context, f Filter) ([]Artifact, error)

	// Open returns a reader for the artifact.
	Open(a Artifact) (io.ReadCloser, error)

	// IsLive reports whether the owning agent process is currently running.
	IsLive() (bool, error)

	// Rewrite applies edits in place. v0.2.
	Rewrite(a Artifact, edits []Edit) error

	// Delete removes the entire session containing this artifact. v0.3.
	// Implementations should remove every artifact tied to the same
	// Session, not just the single one passed in. SQLite-backed adapters
	// must DELETE the relevant rows; file-backed adapters must os.Remove.
	Delete(a Artifact) error
}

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

const (
	codexName    = "codex"
	codexEnvVar  = "CODEX_HOME"
	codexProcess = "codex"
)

var codexMarkers = []string{"auth.json", "config.toml", "sessions"}

type codexAdapter struct {
	root string
}

func NewCodex(override string) Adapter {
	root := resolveDir(override, codexEnvVar, filepath.Join(homeDir(), ".codex"))
	return &codexAdapter{root: root}
}

func (c *codexAdapter) Name() string   { return codexName }
func (c *codexAdapter) Root() string   { return c.root }
func (c *codexAdapter) EnvVar() string { return codexEnvVar }

func (c *codexAdapter) Detected() bool { return markerExists(c.root, codexMarkers) }

func (c *codexAdapter) IsLive() (bool, error) { return processRunning(codexProcess) }

func (c *codexAdapter) Discover(ctx context.Context, f Filter) ([]Artifact, error) {
	if !c.Detected() {
		return nil, nil
	}
	now := f.Now
	if now.IsZero() {
		now = time.Now()
	}
	_ = now // age filter applied at action stage

	var arts []Artifact

	// Active sessions: ~/.codex/sessions/YYYY/MM/DD/*.jsonl
	sessions := filepath.Join(c.root, "sessions")
	if err := walkJSONL(ctx, sessions, codexName, FormatJSONL, &arts); err != nil {
		return arts, err
	}

	// Archived: same shape, distinct dir.
	archived := filepath.Join(c.root, "archived_sessions")
	if err := walkJSONL(ctx, archived, codexName, FormatJSONL, &arts); err != nil {
		return arts, err
	}

	// Global history: single append-only JSONL.
	if info, err := os.Stat(filepath.Join(c.root, "history.jsonl")); err == nil {
		arts = append(arts, Artifact{
			Tool:    codexName,
			Path:    filepath.Join(c.root, "history.jsonl"),
			Format:  FormatJSONL,
			Mtime:   info.ModTime(),
			Bytes:   info.Size(),
			Session: "global:history",
		})
	}

	// Text logs.
	logs := filepath.Join(c.root, "log")
	_ = filepath.WalkDir(logs, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		arts = append(arts, Artifact{
			Tool:    codexName,
			Path:    path,
			Format:  FormatText,
			Mtime:   info.ModTime(),
			Bytes:   info.Size(),
			Session: "log:" + filepath.Base(path),
		})
		return nil
	})

	return arts, nil
}

func (c *codexAdapter) Open(a Artifact) (io.ReadCloser, error) { return os.Open(a.Path) }

func (c *codexAdapter) Rewrite(a Artifact, edits []Edit) error {
	return fmt.Errorf("codex rewrite: not implemented in v0.1")
}

// Delete removes a Codex JSONL session or log file. Codex stores each
// conversation in its own file; the session==artifact mapping is 1:1.
// global history.jsonl is deleted only if explicitly targeted (the
// caller checks Session before invoking Delete).
func (c *codexAdapter) Delete(a Artifact) error {
	if err := os.Remove(a.Path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("codex delete %s: %w", a.Path, err)
	}
	return nil
}

// walkJSONL collects *.jsonl files under root into arts. Missing root is
// silently ignored. Callers pass the artifact tool/format.
func walkJSONL(ctx context.Context, root, tool string, format ArtifactFormat, arts *[]Artifact) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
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
		if !strings.HasSuffix(path, ".jsonl") {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		// Session id from filename minus extension.
		session := strings.TrimSuffix(filepath.Base(path), ".jsonl")
		*arts = append(*arts, Artifact{
			Tool:    tool,
			Path:    path,
			Format:  format,
			Mtime:   info.ModTime(),
			Bytes:   info.Size(),
			Session: session,
		})
		return nil
	})
}

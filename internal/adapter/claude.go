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
	claudeName    = "claude-code"
	claudeEnvVar  = "CLAUDE_CONFIG_DIR"
	claudeProcess = "claude"
)

var claudeMarkers = []string{"settings.json", "projects"}

type claudeAdapter struct {
	root string
}

// NewClaude builds a Claude Code adapter. override is the CLI flag value;
// empty falls through to env var then default.
func NewClaude(override string) Adapter {
	root := resolveDir(override, claudeEnvVar, filepath.Join(homeDir(), ".claude"))
	return &claudeAdapter{root: root}
}

func (c *claudeAdapter) Name() string   { return claudeName }
func (c *claudeAdapter) Root() string   { return c.root }
func (c *claudeAdapter) EnvVar() string { return claudeEnvVar }

func (c *claudeAdapter) Detected() bool {
	return markerExists(c.root, claudeMarkers)
}

func (c *claudeAdapter) IsLive() (bool, error) {
	return processRunning(claudeProcess)
}

func (c *claudeAdapter) Discover(ctx context.Context, f Filter) ([]Artifact, error) {
	if !c.Detected() {
		return nil, nil
	}
	now := f.Now
	if now.IsZero() {
		now = time.Now()
	}

	var arts []Artifact
	projects := filepath.Join(c.root, "projects")
	err := filepath.WalkDir(projects, func(path string, d fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			// Permission errors etc. — skip the entry, keep walking.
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
		info, err := d.Info()
		if err != nil {
			return nil
		}
		if f.OlderThan > 0 && now.Sub(info.ModTime()) < f.OlderThan {
			// Within fresh window; still emit so scan can read but mutations skip.
			// Filter is advisory at discovery, enforced at action.
		}
		arts = append(arts, Artifact{
			Tool:    claudeName,
			Path:    path,
			Format:  FormatJSONL,
			Mtime:   info.ModTime(),
			Bytes:   info.Size(),
			Session: claudeSessionFromPath(path),
		})
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return arts, fmt.Errorf("claude walk: %w", err)
	}

	// Todos directory — small JSON files holding todo state. Often safe but
	// occasionally captures pasted secrets verbatim.
	todos := filepath.Join(c.root, "todos")
	if entries, err := os.ReadDir(todos); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			arts = append(arts, Artifact{
				Tool:    claudeName,
				Path:    filepath.Join(todos, e.Name()),
				Format:  FormatJSON,
				Mtime:   info.ModTime(),
				Bytes:   info.Size(),
				Session: "todos:" + e.Name(),
			})
		}
	}

	return arts, nil
}

func (c *claudeAdapter) Open(a Artifact) (io.ReadCloser, error) {
	return os.Open(a.Path)
}

func (c *claudeAdapter) Rewrite(a Artifact, edits []Edit) error {
	return fmt.Errorf("claude rewrite: not implemented in v0.1")
}

// Delete removes the JSONL transcript file. Subagent files share the
// session id and are removed alongside their parent.
func (c *claudeAdapter) Delete(a Artifact) error {
	if err := os.Remove(a.Path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("claude delete %s: %w", a.Path, err)
	}
	// Also drop matching subagent file if it exists. Path layout:
	// projects/<slug>/<uuid>.jsonl  → subagents at
	// projects/<slug>/subagents/<uuid>.jsonl
	dir, file := filepath.Split(a.Path)
	if !strings.HasSuffix(dir, "subagents"+string(filepath.Separator)) {
		sub := filepath.Join(strings.TrimSuffix(dir, string(filepath.Separator)), "subagents", file)
		if _, err := os.Stat(sub); err == nil {
			_ = os.Remove(sub)
		}
	}
	return nil
}

// claudeSessionFromPath maps projects/<slug>/<uuid>.jsonl → "<slug>/<uuid>".
// Subagent transcripts share their parent uuid. Used to group artifacts in
// future delete-whole-session paths.
func claudeSessionFromPath(p string) string {
	dir, file := filepath.Split(p)
	id := strings.TrimSuffix(file, ".jsonl")
	parent := filepath.Base(filepath.Dir(strings.TrimSuffix(dir, string(filepath.Separator))))
	if filepath.Base(strings.TrimSuffix(dir, string(filepath.Separator))) == "subagents" {
		return parent + "/" + id
	}
	return filepath.Base(strings.TrimSuffix(dir, string(filepath.Separator))) + "/" + id
}

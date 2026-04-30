package adapter

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	piName    = "pi"
	piEnvVar  = "" // no documented override; revisit when known
	piProcess = "pi"
)

var piMarkers = []string{"agent", "pi-acp"}

type piAdapter struct {
	root string
}

func NewPi(override string) Adapter {
	root := resolveDir(override, piEnvVar, filepath.Join(homeDir(), ".pi"))
	return &piAdapter{root: root}
}

func (p *piAdapter) Name() string   { return piName }
func (p *piAdapter) Root() string   { return p.root }
func (p *piAdapter) EnvVar() string { return piEnvVar }

func (p *piAdapter) Detected() bool { return markerExists(p.root, piMarkers) }

func (p *piAdapter) IsLive() (bool, error) { return processRunning(piProcess) }

func (p *piAdapter) Discover(ctx context.Context, f Filter) ([]Artifact, error) {
	if !p.Detected() {
		return nil, nil
	}
	now := f.Now
	if now.IsZero() {
		now = time.Now()
	}
	_ = now

	var arts []Artifact

	sessions := filepath.Join(p.root, "agent", "sessions")
	err := filepath.WalkDir(sessions, func(path string, d fs.DirEntry, err error) error {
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
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		// Pi sessions may be JSON, JSONL, or proprietary; treat as JSON-like
		// best-effort. Format detection sharpened in v0.2 once a fixture lands.
		arts = append(arts, Artifact{
			Tool:    piName,
			Path:    path,
			Format:  FormatJSON,
			Mtime:   info.ModTime(),
			Bytes:   info.Size(),
			Session: filepath.Base(path),
		})
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return arts, fmt.Errorf("pi walk: %w", err)
	}

	// session-map.json indexes sessions; scan it too.
	mapFile := filepath.Join(p.root, "pi-acp", "session-map.json")
	if info, err := os.Stat(mapFile); err == nil {
		arts = append(arts, Artifact{
			Tool:    piName,
			Path:    mapFile,
			Format:  FormatJSON,
			Mtime:   info.ModTime(),
			Bytes:   info.Size(),
			Session: "pi-acp:session-map",
		})
	}

	return arts, nil
}

func (p *piAdapter) Open(a Artifact) (io.ReadCloser, error) { return os.Open(a.Path) }

func (p *piAdapter) Rewrite(a Artifact, edits []Edit) error {
	return fmt.Errorf("pi rewrite: not implemented in v0.1")
}

// Delete removes a Pi session file. session-map.json is left alone in
// v0.3; Pi appears to ignore stale entries on its own. If that turns
// out to break Pi's UI, we will rewrite the index here in v0.3.x.
func (p *piAdapter) Delete(a Artifact) error {
	if err := os.Remove(a.Path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("pi delete %s: %w", a.Path, err)
	}
	return nil
}

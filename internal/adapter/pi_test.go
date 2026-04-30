package adapter

import (
	"context"
	"path/filepath"
	"testing"
)

func TestPiDiscover(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "agent", "auth.json"), `{}`)
	mustWrite(t, filepath.Join(root, "pi-acp", "session-map.json"), `{}`)
	mustWrite(t, filepath.Join(root, "agent", "sessions", "p1", "2026-03-02T12-09-13-869Z_x.jsonl"), "{}\n")
	mustWrite(t, filepath.Join(root, "agent", "sessions", "p2", "2026-04-01T10-00-00-000Z_y.jsonl"), "{}\n")

	a := NewPi(root)
	if !a.Detected() {
		t.Fatal("expected Detected=true")
	}
	arts, err := a.Discover(context.Background(), Filter{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	wantPaths := map[string]bool{
		filepath.Join(root, "agent", "sessions", "p1", "2026-03-02T12-09-13-869Z_x.jsonl"): false,
		filepath.Join(root, "agent", "sessions", "p2", "2026-04-01T10-00-00-000Z_y.jsonl"): false,
		filepath.Join(root, "pi-acp", "session-map.json"):                                  false,
	}
	for _, art := range arts {
		if _, ok := wantPaths[art.Path]; ok {
			wantPaths[art.Path] = true
		}
	}
	for p, found := range wantPaths {
		if !found {
			t.Errorf("missing artifact: %s", p)
		}
	}
}

func TestPiNotDetectedOnEmptyDir(t *testing.T) {
	a := NewPi(t.TempDir())
	if a.Detected() {
		t.Fatal("expected Detected=false")
	}
}

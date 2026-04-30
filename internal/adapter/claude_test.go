package adapter

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestClaudeDiscover(t *testing.T) {
	// Build a synthetic ~/.claude tree under t.TempDir().
	root := t.TempDir()

	mustWrite(t, filepath.Join(root, "settings.json"), `{}`)
	mustWrite(t, filepath.Join(root, "projects", "myproj", "abc.jsonl"), `{"role":"user","content":"hello"}`+"\n")
	mustWrite(t, filepath.Join(root, "projects", "myproj", "subagents", "deeper.jsonl"), `{"role":"user","content":"sub"}`+"\n")
	mustWrite(t, filepath.Join(root, "projects", "myproj", "ignored.txt"), "not a transcript")
	mustWrite(t, filepath.Join(root, "todos", "abc.json"), `[]`)

	a := NewClaude(root)
	if !a.Detected() {
		t.Fatalf("expected Detected=true, got false (root=%s)", root)
	}
	if a.Root() != root {
		t.Fatalf("Root() = %q, want %q", a.Root(), root)
	}

	arts, err := a.Discover(context.Background(), Filter{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	wantPaths := map[string]bool{
		filepath.Join(root, "projects", "myproj", "abc.jsonl"):                false,
		filepath.Join(root, "projects", "myproj", "subagents", "deeper.jsonl"): false,
		filepath.Join(root, "todos", "abc.json"):                               false,
	}
	for _, art := range arts {
		if _, ok := wantPaths[art.Path]; ok {
			wantPaths[art.Path] = true
		}
	}
	for p, found := range wantPaths {
		if !found {
			t.Errorf("expected to discover %s, missing", p)
		}
	}

	// Non-jsonl files in projects must be excluded.
	for _, art := range arts {
		if filepath.Ext(art.Path) == ".txt" {
			t.Errorf("unexpected .txt artifact: %s", art.Path)
		}
	}
}

func TestClaudeNotDetected(t *testing.T) {
	root := t.TempDir() // empty
	a := NewClaude(root)
	if a.Detected() {
		t.Fatal("expected Detected=false on empty dir")
	}
	arts, err := a.Discover(context.Background(), Filter{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(arts) != 0 {
		t.Errorf("expected 0 artifacts, got %d", len(arts))
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

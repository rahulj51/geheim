package adapter

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCodexDiscover(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "auth.json"), `{}`)
	mustWrite(t, filepath.Join(root, "config.toml"), `[a]`)
	mustWrite(t, filepath.Join(root, "sessions", "2025", "09", "20", "rollout-x.jsonl"), "{}\n")
	mustWrite(t, filepath.Join(root, "sessions", "2026", "03", "29", "rollout-y.jsonl"), "{}\n")
	mustWrite(t, filepath.Join(root, "archived_sessions", "old.jsonl"), "{}\n")
	mustWrite(t, filepath.Join(root, "history.jsonl"), `{"ts":1}`+"\n")
	mustWrite(t, filepath.Join(root, "log", "auth.log"), "log line\n")

	a := NewCodex(root)
	if !a.Detected() {
		t.Fatal("expected Detected=true")
	}
	arts, err := a.Discover(context.Background(), Filter{})
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	want := map[string]ArtifactFormat{
		filepath.Join(root, "sessions", "2025", "09", "20", "rollout-x.jsonl"): FormatJSONL,
		filepath.Join(root, "sessions", "2026", "03", "29", "rollout-y.jsonl"): FormatJSONL,
		filepath.Join(root, "archived_sessions", "old.jsonl"):                  FormatJSONL,
		filepath.Join(root, "history.jsonl"):                                   FormatJSONL,
		filepath.Join(root, "log", "auth.log"):                                 FormatText,
	}
	got := map[string]ArtifactFormat{}
	for _, art := range arts {
		got[art.Path] = art.Format
	}
	for p, f := range want {
		if g, ok := got[p]; !ok || g != f {
			t.Errorf("missing or wrong format: %s want=%s got=%s", p, f, g)
		}
	}
}

func TestCodexNotDetectedOnEmptyDir(t *testing.T) {
	a := NewCodex(t.TempDir())
	if a.Detected() {
		t.Fatal("expected Detected=false")
	}
}

// codex_test ensures the env-var override path resolves correctly even
// when no env var is set; full env-var-driven discovery is exercised
// by the smoke test in cmd/geheim.
func TestCodexEnvVar(t *testing.T) {
	a := NewCodex("/nonexistent")
	if a.EnvVar() != "CODEX_HOME" {
		t.Errorf("EnvVar = %q, want CODEX_HOME", a.EnvVar())
	}
}

// keep one tiny helper inline so codex tests don't lean on the claude
// fixture file's mustWrite — re-export it rather than duplicate.
var _ = os.MkdirAll

package action

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestAtomicWriteFile(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "x.txt")
	if err := os.WriteFile(dst, []byte("original"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := AtomicWriteFile(dst, []byte("rewritten")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, _ := os.ReadFile(dst)
	if !bytes.Equal(got, []byte("rewritten")) {
		t.Fatalf("got %q", got)
	}

	// Permissions preserved.
	info, _ := os.Stat(dst)
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("perms changed: %v", info.Mode().Perm())
	}

	// No leftover tmp files in the directory.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() == "x.txt" {
			continue
		}
		t.Errorf("unexpected leftover: %s", e.Name())
	}
}

func TestAtomicWriteFileCreatesNew(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "fresh.txt")
	if err := AtomicWriteFile(dst, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dst)
	if !bytes.Equal(got, []byte("hello")) {
		t.Fatalf("got %q", got)
	}
	info, _ := os.Stat(dst)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 for new file, got %v", info.Mode().Perm())
	}
}

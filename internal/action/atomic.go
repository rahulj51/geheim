package action

import (
	"fmt"
	"os"
	"path/filepath"
)

// AtomicWriteFile writes data to dst using a tmp + rename(2) sequence.
// Permissions are inherited from the existing file when present, else
// fall back to 0o600 — never world-readable.
//
// On failure the tmp file is removed; the original is untouched.
func AtomicWriteFile(dst string, data []byte) error {
	mode := os.FileMode(0o600)
	if info, err := os.Stat(dst); err == nil {
		mode = info.Mode().Perm()
	}

	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".geheim-redact-*")
	if err != nil {
		return fmt.Errorf("tmp create: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { os.Remove(tmpPath) }

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		cleanup()
		return fmt.Errorf("tmp write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		cleanup()
		return fmt.Errorf("tmp sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("tmp close: %w", err)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		cleanup()
		return fmt.Errorf("tmp chmod: %w", err)
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		cleanup()
		return fmt.Errorf("rename: %w", err)
	}
	// fsync the parent directory so the rename is durable across a crash.
	// Without this, ext4 (and most journaled filesystems) can lose the
	// rename on power loss — the directory entry can revert to pointing
	// at the old inode, leaving the rewrite invisible. Best-effort: a
	// directory open failure here is not fatal, the data is already on
	// disk; we only lose durability of the rename ordering.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

package adapter

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// homeDir returns the user's home directory; falls back to $HOME.
// Returns empty string only when neither resolves; callers must treat
// "" as "do nothing" rather than joining it into a relative path that
// would resolve under the cwd.
func homeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	return os.Getenv("HOME")
}

// xdgDataHome returns $XDG_DATA_HOME if set, else ~/.local/share.
func xdgDataHome() string {
	if v := os.Getenv("XDG_DATA_HOME"); v != "" {
		return v
	}
	return filepath.Join(homeDir(), ".local", "share")
}

// resolveDir picks a directory using this precedence:
//  1. CLI override (passed in via override)
//  2. tool-specific env var
//  3. default path
//
// The chosen path is returned regardless of existence; callers should
// verify with markerExists.
func resolveDir(override, envVar, defaultPath string) string {
	if override != "" {
		return override
	}
	if envVar != "" {
		if v := os.Getenv(envVar); v != "" {
			return v
		}
	}
	return defaultPath
}

// markerExists returns true when at least one marker file or directory
// exists relative to root. Used to confirm a tool is installed before
// engaging its adapter.
func markerExists(root string, markers []string) bool {
	if root == "" {
		return false
	}
	for _, m := range markers {
		if _, err := os.Stat(filepath.Join(root, m)); err == nil {
			return true
		}
	}
	return false
}

// processRunning reports whether any process has executable basename
// matching name exactly. Uses `pgrep -x` to avoid the substring-on-cmdline
// false positives produced by `pgrep -f` (which matches "claude" inside
// "/Logi Tune.app/...", paths, npm exec lines, etc.).
//
// Returns (false, nil) on no match, (true, nil) on match. Any other
// failure (pgrep binary missing, exec error) is reported as
// (false, err). Callers MUST treat err != nil as fail-safe: if we
// cannot prove the agent is idle, we should not mutate.
func processRunning(name string) (bool, error) {
	cmd := exec.Command("pgrep", "-x", name)
	out, err := cmd.Output()
	if err != nil {
		// pgrep exits 1 with no output when there is no match.
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 {
			return false, nil
		}
		return false, err
	}
	return len(strings.TrimSpace(string(out))) > 0, nil
}

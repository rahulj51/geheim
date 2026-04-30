package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"

	"github.com/rahulj51/geheim/internal/scan"
)

func homeDir() (string, error) { return os.UserHomeDir() }

// bytesReader wraps a byte slice as an io.Reader without sharing
// storage. Small helper used by redact's in-memory scan path.
func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// buildScanner constructs a Scanner from the built-in catalog plus any
// rules loaded from the user config. Also installs user-allowlist
// entries on the scanner's allowlist via SetUserAllowlist. ConfigPath
// is resolved as: explicit flag, else the platform default. A missing
// file at the default location is not an error — the user simply gets
// the built-in catalog. Warnings about slow regexes go to stderr when
// progress output is enabled.
func buildScanner(g *Globals, progress io.Writer) (*scan.Scanner, error) {
	path := g.ConfigPath
	if path == "" {
		path = scan.DefaultUserConfigPath()
	}
	cfg, err := scan.LoadUserConfig(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	userRules, warnings, err := scan.CompileUserRules(cfg)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	for _, w := range warnings {
		fmt.Fprintln(progress, "geheim: warning:", w)
	}
	scan.SetUserAllowlist(cfg.Allowlist)
	if len(userRules) > 0 || len(cfg.Allowlist) > 0 {
		fmt.Fprintf(progress, "geheim: loaded %d custom rule(s) and %d allowlist entries from %s\n",
			len(userRules), len(cfg.Allowlist), path)
	}
	return scan.NewScanner(append(scan.DefaultRules(), userRules...)), nil
}

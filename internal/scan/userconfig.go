package scan

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"gopkg.in/yaml.v3"
)

// UserConfig captures rules and allowlist entries loaded from a user
// YAML file. The file is optional; missing files yield an empty config
// with no error so the default-path lookup never fails noisily.
type UserConfig struct {
	Rules     []UserRule `yaml:"rules"`
	Allowlist []string   `yaml:"allowlist"`
}

// UserRule mirrors the internal Rule but uses string patterns so we can
// validate them at load time and report meaningful errors. Names are
// labels only — they appear in scan output and redact tokens; they are
// not deduplicated against the built-in catalog.
type UserRule struct {
	Name    string `yaml:"name"`
	Pattern string `yaml:"pattern"`
	// Context is an optional regex; when non-empty, the rule's primary
	// pattern only fires on a scan unit that also contains a Context
	// match. Mirrors the built-in ContextRe field.
	Context string `yaml:"context,omitempty"`
}

// DefaultUserConfigPath returns the conventional config location:
// $XDG_CONFIG_HOME/geheim/rules.yml, or ~/.config/geheim/rules.yml.
func DefaultUserConfigPath() string {
	if v := os.Getenv("XDG_CONFIG_HOME"); v != "" {
		return filepath.Join(v, "geheim", "rules.yml")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "geheim", "rules.yml")
}

// LoadUserConfig reads and parses path. A missing file is not an error;
// callers receive an empty config they can merge unconditionally.
func LoadUserConfig(path string) (*UserConfig, error) {
	if path == "" {
		return &UserConfig{}, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &UserConfig{}, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var cfg UserConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &cfg, nil
}

// CompileUserRules turns the user-config rule list into a slice of
// in-memory Rule values. Validates each pattern compiles and that it
// does not exhibit obvious super-linear behavior on a synthetic
// adversarial input. Returns the list and a slice of warnings (e.g.
// rules that took close to but under the ReDoS threshold).
func CompileUserRules(cfg *UserConfig) ([]Rule, []string, error) {
	if cfg == nil || len(cfg.Rules) == 0 {
		return nil, nil, nil
	}
	out := make([]Rule, 0, len(cfg.Rules))
	var warnings []string
	for i, ur := range cfg.Rules {
		if ur.Name == "" {
			return nil, warnings, fmt.Errorf("rule %d: missing name", i)
		}
		if ur.Pattern == "" {
			return nil, warnings, fmt.Errorf("rule %q: missing pattern", ur.Name)
		}
		re, err := regexp.Compile(ur.Pattern)
		if err != nil {
			return nil, warnings, fmt.Errorf("rule %q: invalid pattern: %w", ur.Name, err)
		}
		var ctxRe *regexp.Regexp
		if ur.Context != "" {
			ctxRe, err = regexp.Compile(ur.Context)
			if err != nil {
				return nil, warnings, fmt.Errorf("rule %q: invalid context: %w", ur.Name, err)
			}
		}
		if msg := redosCheck(re); msg != "" {
			warnings = append(warnings, fmt.Sprintf("rule %q: %s", ur.Name, msg))
			// Keep the rule; warnings, not failures.
		}
		out = append(out, Rule{Name: ur.Name, Re: re, ContextRe: ctxRe})
	}
	return out, warnings, nil
}

// redosCheck runs the regex against a 64KB random ASCII payload with a
// hard time bound. Real malicious patterns are usually catastrophic on
// even modest inputs; this catches the obvious offenders without
// adding a heavyweight dependency. Returns a non-empty advisory string
// when the regex exceeds the threshold.
//
// Go's RE2-based regexp is linear-time on regular regex syntax, so
// most patterns will return well under the threshold. The check exists
// to catch malicious config attempts (huge alternations, deeply nested
// quantifiers) and is intentionally not a hard fail.
func redosCheck(re *regexp.Regexp) string {
	const limit = 200 * time.Millisecond
	buf := make([]byte, 64*1024)
	if _, err := rand.Read(buf); err != nil {
		return ""
	}
	// Map non-printable bytes to ASCII so the regex sees realistic input.
	for i, b := range buf {
		buf[i] = 32 + (b % 95) // [32, 126]
	}
	start := time.Now()
	_ = re.FindAll(buf, -1)
	if d := time.Since(start); d > limit {
		return fmt.Sprintf("regex took %s on a 64KB synthetic input (>%s threshold); consider tightening", d.Round(time.Millisecond), limit)
	}
	return ""
}

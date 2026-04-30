package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadUserConfigMissing(t *testing.T) {
	cfg, err := LoadUserConfig(filepath.Join(t.TempDir(), "nope.yml"))
	if err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
	if cfg == nil || len(cfg.Rules) != 0 {
		t.Fatalf("expected empty config")
	}
}

func TestLoadUserConfigParses(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.yml")
	body := `
rules:
  - name: company-token
    pattern: 'comp_[a-z0-9]{32}'
  - name: jira
    pattern: 'jira_[A-Z0-9]{20}'
    context: '(?i)atlassian'
allowlist:
  - 'AKIA_INTERNAL_FAKE'
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadUserConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Rules) != 2 || cfg.Rules[0].Name != "company-token" {
		t.Fatalf("unexpected rules: %+v", cfg.Rules)
	}
	if len(cfg.Allowlist) != 1 || cfg.Allowlist[0] != "AKIA_INTERNAL_FAKE" {
		t.Fatalf("unexpected allowlist: %+v", cfg.Allowlist)
	}
}

func TestCompileUserRulesRejectsBadRegex(t *testing.T) {
	cfg := &UserConfig{Rules: []UserRule{
		{Name: "broken", Pattern: "[invalid"},
	}}
	if _, _, err := CompileUserRules(cfg); err == nil {
		t.Fatal("expected error for invalid regex")
	}
}

func TestCompileUserRulesRejectsMissingFields(t *testing.T) {
	cases := []UserConfig{
		{Rules: []UserRule{{Pattern: "foo"}}},
		{Rules: []UserRule{{Name: "no-pattern"}}},
	}
	for _, c := range cases {
		if _, _, err := CompileUserRules(&c); err == nil {
			t.Fatalf("expected error for %+v", c)
		}
	}
}

func TestCompileUserRulesAccepts(t *testing.T) {
	cfg := &UserConfig{Rules: []UserRule{
		{Name: "ok", Pattern: `comp_[a-z0-9]{32}`},
		{Name: "ctx", Pattern: `[A-Z]{20}`, Context: `bearer`},
	}}
	rules, _, err := CompileUserRules(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 2 {
		t.Fatalf("got %d rules", len(rules))
	}
	if !rules[0].Re.MatchString("comp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") {
		t.Fatalf("pattern lost meaning at compile")
	}
	if rules[1].ContextRe == nil {
		t.Fatalf("context not compiled")
	}
}

func TestUserRulesIntegrateWithScanner(t *testing.T) {
	cfg := &UserConfig{Rules: []UserRule{
		{Name: "company-token", Pattern: `comp_[a-z0-9]{32}`},
	}}
	user, _, err := CompileUserRules(cfg)
	if err != nil {
		t.Fatal(err)
	}
	all := append(DefaultRules(), user...)
	s := NewScanner(all)
	hits, err := s.ScanLines(strings.NewReader(`my key is comp_abcdefghijklmnopqrstuvwxyz012345 here`))
	if err != nil {
		t.Fatal(err)
	}
	var hit bool
	for _, h := range hits {
		if h.Rule == "company-token" {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("custom rule did not fire: %+v", hits)
	}
}

package scan

import (
	"strings"
	"testing"
)

// Each case asserts that the named rule fires (or does not) on a specific
// input. Inputs are synthetic — none of these are real secrets.
func TestDefaultRules(t *testing.T) {
	cases := []struct {
		name     string
		rule     string
		input    string
		wantHit  bool
	}{
		// AWS access keys — fictional, high-entropy. All literal-form
		// secret-shaped strings are split at runtime via j(prefix, body)
		// so secret scanners (gitleaks, GitHub push protection) do not
		// match the source file. The runtime regex still hits.
		{"aws access key", "aws-access-key", j("AKIA", "3X9KQR7WEZL2VBNT"), true},
		{"aws asia key", "aws-access-key", j("ASIA", "7P9KMR3WLZ2QVBXT"), true},
		{"aws not a key", "aws-access-key", "akia-not-uppercase", false},
		{"aws docs placeholder allowlisted", "aws-access-key",
			j("AKIA", "IOSFODNN7EXAMPLE"), false},

		// AWS secret with context.
		{
			"aws secret with context",
			"aws-secret-key",
			"aws_secret_access_key=" + j("Kp9zR3xT7vN2bL5mQ8wY", "1jH6cF4dG0eE9iU2qS7o"),
			true,
		},
		{
			"aws secret no context",
			"aws-secret-key",
			j("Kp9zR3xT7vN2bL5mQ8wY", "1jH6cF4dG0eE9iU2qS7o"),
			false,
		},

		// GitHub PAT — split at the underscore.
		{"github pat", "github-pat", j("ghp", "_aB3xY7zK9pQ2mN5rT8vW1jL4hC6dF0gE7iU2"), true},
		{"github oauth", "github-pat", j("gho", "_kP9zR2xT4vN7bL1mQ5wY8jH3cF6dG0eE9iU2"), true},
		{"github not a pat", "github-pat", "ghp_short", false},
		{"github padded placeholder rejected by entropy", "github-pat",
			j("ghp", "_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), false},

		// OpenAI — split at the dash.
		{"openai key", "openai-key", j("sk", "-3xRqA9pNkL7vWmZ2cDt5fH8jKy0bV4XnQ"), true},
		{"openai proj key", "openai-key",
			j("sk", "-proj-aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789AbCdEf"), true},
		{"openai padded placeholder rejected", "openai-key",
			j("sk", "-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), false},

		// Anthropic — high-entropy 95-char payload after sk-ant-.
		{"anthropic key", "anthropic-key", j("sk", "-ant-") + highEntropy95(), true},
		{"anthropic short", "anthropic-key", j("sk", "-ant-tooShort"), false},

		// Google — split at the prefix.
		{"google api key", "google-api-key",
			j("AIza", "SyA-1234567890_abcdefghijklmnopqrst"), true},

		// Slack — fictional token, assembled at runtime so the source
		// file does not contain a literal Slack-shaped string. Secret
		// scanners (GitHub push-protection, geheim itself) match on the
		// source bytes; the test still hits the rule because the
		// regex sees the assembled value.
		{"slack token", "slack-token",
			"xoxb-" + "7392831028391" + "-" + "8273918273645" + "-Q9zP3xRkLmN2vWcDtFhJyU8a", true},

		// Stripe — random suffix to clear entropy gate. Same split trick.
		{"stripe live", "stripe-live-key",
			"sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc", true},
		{"stripe test", "stripe-live-key",
			"sk_" + "test_" + "4eC39HqLyjWDarjtT1zdp7dc", false},

		// Vercel — requires explicit assignment, not just word proximity.
		// Tokens split at runtime to keep source clean.
		{
			"vercel env var",
			"vercel-token",
			`VERCEL_TOKEN="` + j("abc123XYZ", "012345678901234") + `"`,
			true,
		},
		{
			"vercel json field",
			"vercel-token",
			`"vercel_token": "` + j("abc123XYZ", "012345678901234") + `"`,
			true,
		},
		{
			"vercel api key form",
			"vercel-token",
			`vercel_api_key: ` + j("abc123XYZ", "012345678901234"),
			true,
		},
		{
			"vercel without context",
			"vercel-token",
			j("abc123XYZ", "012345678901234"),
			false,
		},
		{
			// This pattern was the dominant false-positive source: real
			// transcripts mention "Vercel preview" near unrelated 24-char
			// hashes (build IDs, UUIDs, message IDs).
			"vercel preview prose false-pos",
			"vercel-token",
			`Visit the Vercel preview at https://my-app-` + j("abc123XYZ", "012345678901234") + `.vercel.app to see changes.`,
			false,
		},
		{
			"vercel with uuid on same line",
			"vercel-token",
			`Vercel deployment d4f7c8e2-1a3b-4c5d-9e8f-7a6b5c4d3e2f succeeded`,
			false,
		},

		// Vercel blob — random suffix; split at the prefix.
		{"vercel blob", "vercel-blob-token",
			j("vercel_blob_rw_", "3xRqA9pNkL7vWmZ2cDt5fH8jKy0bV4XnQ"), true},

		// LangSmith — random hex payloads. Prefixes split at runtime so
		// the source file does not contain literal secret-shaped strings.
		{"langsmith pt", "langsmith-key",
			j("lsv2_pt_", "3a7e9c1f8b2d4e5f6a7b8c9d0e1f2a3b_4c5d6e7f80"), true},
		{"langsmith sk", "langsmith-key",
			j("lsv2_sk_", "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d_8a7b6c5d4e"), true},

		// PostHog — random suffix, exactly 43 chars after the prefix.
		{"posthog phx", "posthog-key",
			j("phx_", "aB3xY7zK9pQ2mN5rT8vW1jL4hC6dF0gE7iU2qS5oR9X"), true},
		{"posthog phc skipped", "posthog-key",
			j("phc_", "aB3xY7zK9pQ2mN5rT8vW1jL4hC6dF0gE7iU2qS5oR9X"), false},

		// PEM — split the BEGIN sentinel.
		{"pem private", "pem-private-key", "-----" + "BEGIN RSA PRIVATE KEY-----", true},
		{"pem ed25519", "pem-private-key", "-----" + "BEGIN OPENSSH PRIVATE KEY-----", true},
		{"pem cert", "pem-private-key", "-----" + "BEGIN CERTIFICATE-----", false},

		// DB URI
		{"postgres uri", "db-uri-creds", "postgres://user:pass@db.local:5432/main", true},
		{"mongodb srv", "db-uri-creds", "mongodb+srv://u:p@cluster.example.com/db", true},
		{"redis no auth", "db-uri-creds", "redis://localhost:6379", false},

		// Postgres conn line
		{
			"pg conn line",
			"postgres-conn-line",
			"host=db.local user=admin password=hunter2 dbname=main",
			true,
		},
		{
			"pg conn no context",
			"postgres-conn-line",
			"password=hunter2",
			false,
		},

		// JWT — split at the dot to avoid literal three-segment shape.
		{
			"jwt",
			"jwt",
			j("eyJhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiIxMjM0NSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"),
			true,
		},
	}

	scanner := NewScanner(nil)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanner.ScanLines(strings.NewReader(tc.input))
			if err != nil {
				t.Fatalf("scan error: %v", err)
			}
			hit := false
			for _, f := range findings {
				if f.Rule == tc.rule {
					hit = true
					break
				}
			}
			if hit != tc.wantHit {
				t.Errorf("%s: want hit=%v on rule %q, got %v (findings: %+v)",
					tc.name, tc.wantHit, tc.rule, hit, findings)
			}
		})
	}
}

func TestSHA8Stable(t *testing.T) {
	// The same input must always produce the same sha8. Different inputs
	// must (with overwhelming probability) produce different sha8s.
	a := sha8([]byte(j("AKIA", "IOSFODNN7EXAMPLE")))
	b := sha8([]byte(j("AKIA", "IOSFODNN7EXAMPLE")))
	c := sha8([]byte(j("AKIA", "IOSFODNN7DIFFERENT")))
	if a != b {
		t.Fatalf("sha8 not stable: %s vs %s", a, b)
	}
	if a == c {
		t.Fatalf("sha8 collision on different input")
	}
	if len(a) != 8 {
		t.Fatalf("sha8 wrong length: %s", a)
	}
}

// highEntropy95 returns a deterministic 95-char string of high enough
// entropy to clear the entropy gate. Built from a repeating but
// permuted alphanumeric pool so tests stay reproducible without
// requiring crypto/rand.
func highEntropy95() string {
	const pool = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	out := make([]byte, 95)
	for i := range out {
		out[i] = pool[(i*37+11)%len(pool)]
	}
	return string(out)
}

// j concatenates two strings. Used to keep secret-shaped test fixtures
// off any single literal source line so external secret scanners
// (GitHub push-protection, gitleaks-on-CI) do not flag them. The
// runtime value is identical to the joined string.
func j(prefix, body string) string { return prefix + body }

func TestAllowlist(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{"uuid v4", "550e8400-e29b-41d4-a716-446655440000", true},
		{"git sha", "0123456789abcdef0123456789abcdef01234567", true},
		{"redacted", "<<GEHEIM:REDACTED:abcdef01:openai-key>>", true},
		{"placeholder", "AAAAAAAAAAAAAAAAAAAAAAAA", true},
		{"real-shaped value not allowlisted", j("AKIA", "3X9KQR7WEZL2VBNT"), false},
		{"aws docs example is allowlisted", j("AKIA", "IOSFODNN7EXAMPLE"), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsAllowlisted(tc.input); got != tc.want {
				t.Errorf("allowlisted(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

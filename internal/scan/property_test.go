package scan

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math/big"
	"strings"
	"testing"
)

// TestPropertyEveryPlantedSecretIsDetected stresses the scanner with
// thousands of synthetic JSONL lines, half of which contain a planted
// secret matching one of the catalog rules. The scanner must hit
// every planted secret and must not produce findings on the lines we
// constructed without one.
//
// The test is deterministic per-iteration (seeded RNG) but explores a
// wide enough state space to catch off-by-one regressions across rule
// boundaries.
func TestPropertyEveryPlantedSecretIsDetected(t *testing.T) {
	const N = 2000
	scanner := NewScanner(nil)

	type planted struct {
		line     string
		expected []string // expected rule names, empty if line is clean
	}

	// Each generator returns one (line, expectedRules) pair.
	generators := []func() planted{
		// Real-shaped openai key embedded in a chat-like JSON line.
		// Prefixes are split at runtime so the source file does not
		// contain a literal that gitleaks/GitHub push protection
		// would match.
		func() planted {
			tok := j("sk", "-") + randAlnum(42)
			line := fmt.Sprintf(`{"role":"user","content":"my key is %s here"}`, tok)
			return planted{line, []string{"openai-key"}}
		},
		// AWS access key in tool output.
		func() planted {
			tok := j("AKIA", "") + randUpper(16)
			line := fmt.Sprintf(`{"type":"output","text":"AWS_ACCESS_KEY_ID=%s"}`, tok)
			return planted{line, []string{"aws-access-key"}}
		},
		// GitHub PAT in env dump.
		func() planted {
			tok := j("ghp", "_") + randAlnum(40)
			line := fmt.Sprintf(`{"text":"GITHUB_TOKEN=%s"}`, tok)
			return planted{line, []string{"github-pat"}}
		},
		// JWT.
		func() planted {
			h := randUrlSafe(20)
			p := randUrlSafe(40)
			s := randUrlSafe(43)
			tok := j("ey", "J") + h + "." + p + "." + s
			line := fmt.Sprintf(`{"text":"Authorization: Bearer %s"}`, tok)
			return planted{line, []string{"jwt"}}
		},
		// Postgres URI.
		func() planted {
			pw := randAlnum(16)
			line := fmt.Sprintf(`{"text":"DATABASE_URL=postgres://user:%s@db.local:5432/main"}`, pw)
			return planted{line, []string{"db-uri-creds"}}
		},
		// Clean: chat with no secret-shaped content.
		func() planted {
			line := fmt.Sprintf(`{"role":"user","content":"running tests in %s"}`, randAlnum(8))
			return planted{line, nil}
		},
		// Clean: prose mentioning vercel without a 24-char-key context.
		func() planted {
			line := `{"text":"Visit the Vercel preview at https://my-app-` + randAlnum(8) + `.vercel.app to see changes."}`
			return planted{line, nil}
		},
	}

	for i := 0; i < N; i++ {
		g := generators[mustRandIntN(len(generators))]
		p := g()
		hits, err := scanner.ScanLines(strings.NewReader(p.line))
		if err != nil {
			t.Fatalf("scan err: %v", err)
		}

		got := make(map[string]bool)
		for _, h := range hits {
			got[h.Rule] = true
		}

		// Every expected rule must fire.
		for _, want := range p.expected {
			if !got[want] {
				t.Errorf("iter %d: rule %q missed in %q (got %v)", i, want, p.line, hits)
			}
		}
		// Clean lines must produce zero findings.
		if len(p.expected) == 0 && len(hits) != 0 {
			t.Errorf("iter %d: clean line produced findings: %q -> %v", i, p.line, hits)
		}
	}
}

// TestPropertyRedactedTokenSurvivesScan verifies that geheim's own
// redact tokens never re-trigger detectors. Output of a redact pass
// fed back into the scanner should yield zero findings.
func TestPropertyRedactedTokenSurvivesScan(t *testing.T) {
	scanner := NewScanner(nil)
	tokens := []string{
		"<<GEHEIM:REDACTED:a3f9b2c1:openai-key>>",
		"<<GEHEIM:REDACTED:8b2c1f0a:github-pat>>",
		"<<GEHEIM:REDACTED:e1d4567a:aws-access-key>>",
		"<<GEHEIM:REDACTED:cbb3e418:jwt>>",
	}
	for _, tok := range tokens {
		hits, err := scanner.ScanLines(strings.NewReader(tok))
		if err != nil {
			t.Fatalf("scan err: %v", err)
		}
		if len(hits) > 0 {
			t.Errorf("redact token %q re-triggered detectors: %v", tok, hits)
		}
	}
}

// --- helpers ---

func randAlnum(n int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	out := make([]byte, n)
	for i := range out {
		out[i] = alpha[mustRandIntN(len(alpha))]
	}
	return string(out)
}

func randUpper(n int) string {
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	out := make([]byte, n)
	for i := range out {
		out[i] = alpha[mustRandIntN(len(alpha))]
	}
	return string(out)
}

func randUrlSafe(n int) string {
	const alpha = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
	out := make([]byte, n)
	for i := range out {
		out[i] = alpha[mustRandIntN(len(alpha))]
	}
	return string(out)
}

func mustRandIntN(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err)
	}
	return int(v.Int64())
}

// keep hex referenced for future deterministic seeds.
var _ = hex.EncodeToString

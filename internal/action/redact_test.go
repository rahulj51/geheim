package action

import (
	"bytes"
	"strings"
	"testing"
)

func TestApplyRedactionsEmpty(t *testing.T) {
	in := []byte("hello world")
	out := ApplyRedactions(in, nil)
	if !bytes.Equal(in, out) {
		t.Fatalf("empty matches should pass through")
	}
	// Returned slice must be a copy.
	out[0] = 'H'
	if in[0] == 'H' {
		t.Fatal("output shares storage with input")
	}
}

func TestApplyRedactionsSingleMatch(t *testing.T) {
	in := []byte(`api_key = "` + "sk" + `-abcdef1234567890"`)
	matches := []Match{
		{Offset: int64(11), Length: 19, Rule: "openai-key"},
	}
	out := ApplyRedactions(in, matches)
	if !bytes.HasPrefix(out, []byte(`api_key = "`)) {
		t.Fatalf("prefix preserved: %q", out)
	}
	if !bytes.Contains(out, []byte("<<GEHEIM:REDACTED:")) {
		t.Fatalf("redact token missing: %q", out)
	}
	if bytes.Contains(out, []byte("abcdef1234567890")) {
		t.Fatalf("secret survived: %q", out)
	}
}

func TestApplyRedactionsMultipleMatches(t *testing.T) {
	in := []byte(`first=AAAA second=BBBB third=CCCC`)
	matches := []Match{
		{Offset: int64(6), Length: 4, Rule: "rule-a"},
		{Offset: int64(18), Length: 4, Rule: "rule-b"},
		{Offset: int64(29), Length: 4, Rule: "rule-c"},
	}
	out := ApplyRedactions(in, matches)
	s := string(out)
	for _, secret := range []string{"AAAA", "BBBB", "CCCC"} {
		if strings.Contains(s, secret) {
			t.Fatalf("secret %q survived: %q", secret, s)
		}
	}
	if strings.Count(s, "<<GEHEIM:REDACTED:") != 3 {
		t.Fatalf("expected 3 redactions, got %q", s)
	}
}

func TestApplyRedactionsStableSHA8(t *testing.T) {
	in := []byte("xxAAAAyyy")
	matches := []Match{{Offset: int64(2), Length: 4, Rule: "r"}}
	a := ApplyRedactions(in, matches)
	b := ApplyRedactions(in, matches)
	if !bytes.Equal(a, b) {
		t.Fatal("redact output is non-deterministic")
	}
}

func TestApplyRedactionsOverlappingMatchesCoalesced(t *testing.T) {
	in := []byte("hello AAAAAA world")
	matches := []Match{
		{Offset: int64(6), Length: 6, Rule: "r1"},
		{Offset: int64(7), Length: 4, Rule: "r2"}, // overlaps; should be skipped
	}
	out := ApplyRedactions(in, matches)
	if strings.Count(string(out), "<<GEHEIM:REDACTED:") != 1 {
		t.Fatalf("expected single redaction, got %q", out)
	}
}

func TestApplyRedactionsOutOfBoundsIgnored(t *testing.T) {
	in := []byte("short")
	matches := []Match{{Offset: int64(100), Length: 5, Rule: "r"}}
	out := ApplyRedactions(in, matches)
	if !bytes.Equal(out, in) {
		t.Fatalf("out-of-bounds match should be ignored, got %q", out)
	}
}

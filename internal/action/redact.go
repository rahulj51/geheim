package action

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
)

// RedactToken is the literal string written in place of each detected
// secret. <sha8> uniquely identifies the original secret without
// revealing it; <rule> names the detector that triggered.
//
// Example: <<GEHEIM:REDACTED:a3f9b2c1:openai-key>>
const RedactPrefix = "<<GEHEIM:REDACTED:"
const RedactSuffix = ">>"

// Match describes one secret occurrence in raw bytes; produced by
// the scanner and consumed by ApplyRedactions. Offset is int64 so
// matches in multi-GB JSONL files do not silently truncate on
// 32-bit builds.
type Match struct {
	Offset int64  // byte offset within the input
	Length int    // bytes covered by the secret
	Rule   string // detector name
}

// ApplyRedactions returns a copy of input with each match replaced
// by the canonical RedactToken. Matches are sorted by offset and
// applied in order; overlapping matches are coalesced (later wins).
//
// The input slice is NOT mutated.
func ApplyRedactions(input []byte, matches []Match) []byte {
	if len(matches) == 0 {
		return append([]byte(nil), input...)
	}

	sort.Slice(matches, func(i, j int) bool {
		return matches[i].Offset < matches[j].Offset
	})

	out := make([]byte, 0, len(input))
	var cursor int64
	inputLen := int64(len(input))
	for _, m := range matches {
		if m.Offset < cursor {
			// Overlapping match — skip; the previous redaction already
			// consumed these bytes.
			continue
		}
		if m.Offset > inputLen || m.Offset+int64(m.Length) > inputLen {
			// Defensive: malformed match. Stop here to avoid panics.
			break
		}
		out = append(out, input[cursor:m.Offset]...)
		out = append(out, []byte(redactToken(input[m.Offset:m.Offset+int64(m.Length)], m.Rule))...)
		cursor = m.Offset + int64(m.Length)
	}
	out = append(out, input[cursor:]...)
	return out
}

// redactToken builds the in-place replacement for a single secret.
// SHA8 is the first 8 hex chars of sha256(secret); same secret →
// same token, so reused secrets across files surface visibly.
func redactToken(secret []byte, rule string) string {
	sum := sha256.Sum256(secret)
	sha8 := hex.EncodeToString(sum[:4])
	return fmt.Sprintf("%s%s:%s%s", RedactPrefix, sha8, rule, RedactSuffix)
}

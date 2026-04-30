package scan

import "math"

// minSecretEntropy is the Shannon-entropy floor below which a regex match
// is treated as a placeholder rather than a real secret. Real cryptographic
// tokens are uniformly random — they cluster around 4.5-5.5 bits/char on
// the alphanumeric+symbol alphabet. Doc placeholders, test fixtures, and
// padding strings (AAAAAAAA, 00000000, XXXXXXXX) sit far below 3.0.
//
// 3.0 is conservative: it suppresses obvious padding without touching real
// keys, which empirically never come anywhere near this floor. Tuned on
// the v0.1 corpus (claude-code transcripts containing this project's own
// rules_test.go fixtures). Override path is left for v0.2 custom rules.
const minSecretEntropy = 3.0

// shannonEntropy computes Shannon entropy in bits/char for a byte slice.
// Empty slice returns 0. The result is bounded by log2(unique_bytes), so
// short inputs naturally cap below the theoretical max — that is fine
// for our purposes since real secrets are at least 20 bytes.
func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, x := range b {
		counts[x]++
	}
	n := float64(len(b))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// looksRandomEnough reports whether a candidate secret's entropy clears
// the floor. Used to short-circuit obvious placeholders before they reach
// the user. Patterns shorter than 12 bytes are exempt — entropy is
// noisy on tiny strings, and we trust the regex prefix on its own there.
func looksRandomEnough(payload []byte) bool {
	if len(payload) < 12 {
		return true
	}
	return shannonEntropy(payload) >= minSecretEntropy
}

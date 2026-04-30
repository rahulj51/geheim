package scan

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"io"
)

// Finding describes one secret hit.
type Finding struct {
	Rule     string
	SHA8     string
	Line     int   // 1-based; 0 when the artifact has no line concept
	Offset   int64 // byte offset within the artifact, start of match
	Length   int   // byte length of the secret
}

// Scanner runs a rule set across an io.Reader. It does not retain the raw
// secret value; only the SHA8 hex prefix is kept for finding identity.
type Scanner struct {
	rules []Rule
	// hasCustomRules disables the prefilter when true. Custom user
	// rules likely have prefixes the built-in prefilter does not know
	// about, so the prefilter would silently drop their matches. Cost
	// is small — the prefilter only saves time on rule-prefix-free
	// lines, and adding custom rules means the user has accepted some
	// performance cost for coverage anyway.
	hasCustomRules bool
}

// NewScanner builds a Scanner from a rule slice. Pass nil to use the
// default catalog. To extend the catalog with user rules, append them
// to DefaultRules() before calling — Scanner detects the larger-than-
// default size and disables the prefilter so unknown prefixes still
// match.
func NewScanner(rules []Rule) *Scanner {
	if rules == nil {
		rules = DefaultRules()
	}
	return &Scanner{
		rules:          rules,
		hasCustomRules: len(rules) > len(DefaultRules()),
	}
}

// ScanLines reads r line by line and emits findings. Suitable for JSONL
// and plain-text artifacts. Lines longer than bufio.MaxScanTokenSize are
// truncated; geheim treats truncation as fail-open (secrets in absurdly
// long lines may be missed). v0.2 will switch to buffered byte scanning
// to handle large embedded JSON blobs in JSONL.
//
// Each line is checked against IsRecordSuspicious before regex matching;
// JSONL records whose context keys (file_path, command, etc.) point at
// test/doc/fixture paths are skipped wholesale.
func (s *Scanner) ScanLines(r io.Reader) ([]Finding, error) {
	br := bufio.NewScanner(r)
	br.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	var (
		findings []Finding
		lineNo   int
		offset   int64
	)
	for br.Scan() {
		lineNo++
		line := br.Bytes()
		if !IsRecordSuspicious(line) {
			fs := s.scanBytes(line, offset, lineNo)
			findings = append(findings, fs...)
		}
		offset += int64(len(line)) + 1 // +1 for newline
	}
	return findings, br.Err()
}

// ScanAll buffers the full reader and scans as a single byte slice. Used
// for JSON artifacts where line numbers are not meaningful.
func (s *Scanner) ScanAll(r io.Reader) ([]Finding, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return s.scanBytes(data, 0, 0), nil
}

func (s *Scanner) scanBytes(data []byte, baseOffset int64, line int) []Finding {
	// Pre-filter: most lines in real transcripts have no rule prefix
	// at all. Skip the prefix-anchored rules entirely on those lines.
	// Context-bound rules (postgres-conn-line, vercel-token,
	// aws-secret-key) lack a fixed prefix and run unconditionally;
	// they are cheap (3 rules, short input).
	prefixHit := s.hasCustomRules || hasAnyRulePrefix(data)

	var findings []Finding
	for _, rule := range s.rules {
		if !prefixHit && !ruleNamesNeedingFullScan[rule.Name] {
			continue
		}
		matches := rule.Re.FindAllSubmatchIndex(data, -1)
		if matches == nil {
			continue
		}
		// Apply context filter once per scan unit if defined.
		if rule.ContextRe != nil && !rule.ContextRe.Match(data) {
			continue
		}
		for _, m := range matches {
			start, end := m[0], m[1]
			value := string(data[start:end])
			if IsAllowlisted(value) {
				continue
			}
			// Entropy gate: cryptographic tokens are uniformly random.
			// Padded placeholders (AAAAAAA, 0000000) collapse below the
			// floor and are dropped here without bothering the user.
			//
			// When a rule provides a capture group, the secret is the
			// first submatch; otherwise the whole match. Scan the more
			// specific payload to avoid letting a fixed prefix
			// (vercel_token=) inflate the entropy of an all-A value.
			payload := data[start:end]
			if len(m) >= 4 && m[2] >= 0 {
				payload = data[m[2]:m[3]]
			}
			if !looksRandomEnough(payload) {
				continue
			}
			findings = append(findings, Finding{
				Rule:   rule.Name,
				SHA8:   sha8(data[start:end]),
				Line:   line,
				Offset: baseOffset + int64(start),
				Length: end - start,
			})
		}
	}
	return findings
}

func sha8(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:4])
}

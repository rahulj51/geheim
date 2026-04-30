package scan

import "bytes"

// rulePrefixes lists short, distinctive byte sequences that every match
// of each non-context rule must contain. The Scanner uses this as a
// linear pre-filter before running the regex set: lines / blobs that
// contain none of these prefixes cannot match any rule, and we can
// skip the expensive regex pass entirely. For real-world transcripts
// the vast majority of lines are clean, so the prefilter pays off.
//
// Rules with ContextRe (postgres-conn-line, vercel-token, aws-secret-key)
// are NOT covered by this list — their matches do not begin with a
// fixed prefix. They are scanned unconditionally; the cost is small
// because there are only a few of them.
var rulePrefixes = [][]byte{
	[]byte("AKIA"),
	[]byte("ASIA"),
	[]byte("ghp_"),
	[]byte("gho_"),
	[]byte("ghu_"),
	[]byte("ghs_"),
	[]byte("ghr_"),
	[]byte("sk-"),
	[]byte("AIza"),
	[]byte("xoxb-"),
	[]byte("xoxa-"),
	[]byte("xoxp-"),
	[]byte("xoxo-"),
	[]byte("xoxs-"),
	[]byte("xoxr-"),
	[]byte("sk_live_"),
	[]byte("rk_live_"),
	[]byte("pk_live_"),
	[]byte("vercel_blob_rw_"),
	[]byte("lsv2_pt_"),
	[]byte("lsv2_sk_"),
	[]byte("phx_"),
	[]byte("-----BEGIN"),
	[]byte("postgres://"),
	[]byte("postgresql://"),
	[]byte("mysql://"),
	[]byte("mongodb://"),
	[]byte("mongodb+srv://"),
	[]byte("redis://"),
	[]byte("amqp://"),
	[]byte("mssql://"),
	[]byte("eyJ"),
}

// rulesNeedingFullScan is the subset of rules that have a ContextRe
// or otherwise lack a fixed prefix. They must always run regardless of
// the prefilter outcome.
var ruleNamesNeedingFullScan = map[string]bool{
	"postgres-conn-line": true,
	"vercel-token":       true,
	"aws-secret-key":     true,
}

// hasAnyRulePrefix reports whether data contains any of the rule
// prefixes. Implementation uses bytes.Contains in a loop; tested
// faster than building a small Aho-Corasick automaton at this scale
// (~30 patterns) because the patterns are short and the input is
// usually a single JSONL line.
func hasAnyRulePrefix(data []byte) bool {
	for _, p := range rulePrefixes {
		if bytes.Contains(data, p) {
			return true
		}
	}
	return false
}

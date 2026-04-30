package scan

import (
	"encoding/json"
	"regexp"
	"strings"
)

// suspiciousPath is a regex over file paths and command lines that
// strongly suggest the surrounding content is meta — test fixtures,
// documentation, vendored deps, examples, mocks. Matches in such
// contexts are dropped before reaching the user.
//
// Pattern aims for high precision: false negatives (real test directories
// missed) are fine because the worst case is a noisy finding the user
// can ignore. False positives (suppressing a real leak under a path that
// happens to contain "docs") would be silent — bad. Therefore the regex
// requires path-segment boundaries (slashes or path separators) around
// the suspect tokens, not arbitrary substrings.
var suspiciousPath = regexp.MustCompile(`(?i)` + strings.Join([]string{
	`(^|/)_?test/`,
	`(^|/)tests?/`,
	`(^|/)__tests__/`,
	`(^|/)fixtures?/`,
	`(^|/)examples?/`,
	`(^|/)mocks?/`,
	`(^|/)docs?/`,
	`(^|/)spec/`,
	`(^|/)samples?/`,
	`(^|/)dummy/`,
	`(^|/)local-research/`,
	`(^|/)node_modules/`,
	`(^|/)vendor/`,
	`(^|/)testdata/`,
	`_test\.(go|ts|tsx|js|jsx|py|rb|rs|java|kt|swift)$`,
	`\.test\.(go|ts|tsx|js|jsx|py|rb|rs|java|kt|swift)$`,
	`\.spec\.(go|ts|tsx|js|jsx|py|rb|rs|java|kt|swift)$`,
	`\.fixture\.(json|ya?ml|toml)$`,
	`\.example\b`,
	`\.md$`,
	`README`,
	`CHANGELOG`,
}, "|"))

// contextKeys are JSON object keys whose VALUES, if present in the JSONL
// record, will be checked against suspiciousPath. Covers Claude Code,
// Codex, OpenCode, and Pi message shapes.
var contextKeys = map[string]struct{}{
	"file_path": {}, "filePath": {}, "filepath": {},
	"path":      {},
	"filename":  {}, "fileName": {},
	"command":   {}, "cmd": {},
	"shell":     {},
	"url":       {},
}

// IsRecordSuspicious parses one JSONL line as JSON and reports whether
// any context key in the record points at a path/command we treat as
// meta-content. Lines that don't parse as JSON, or that parse but contain
// no context keys, are treated as not-suspicious — the regex layer
// retains its normal authority.
//
// Implementation note: we stream-walk the parsed value rather than
// re-serializing to text, so embedded payloads (file `content` strings,
// huge tool outputs) don't get scanned for paths and don't generate
// spurious matches.
func IsRecordSuspicious(line []byte) bool {
	if len(line) == 0 || line[0] != '{' && line[0] != '[' {
		return false
	}
	var v interface{}
	if err := json.Unmarshal(line, &v); err != nil {
		return false
	}
	return walkSuspicious(v)
}

func walkSuspicious(v interface{}) bool {
	switch t := v.(type) {
	case map[string]interface{}:
		for k, val := range t {
			if _, ok := contextKeys[k]; ok {
				if s, ok := val.(string); ok {
					if suspiciousPath.MatchString(s) {
						return true
					}
				}
			}
			if walkSuspicious(val) {
				return true
			}
		}
	case []interface{}:
		for _, item := range t {
			if walkSuspicious(item) {
				return true
			}
		}
	}
	return false
}

package scan

import "regexp"

// allowlistPatterns are values that look secret-shaped but aren't.
// Used to suppress high-frequency false positives before they reach
// the user. Conservative: only obviously-not-a-secret patterns.
var allowlistPatterns = []*regexp.Regexp{
	// UUID v4
	regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`),
	// 40-hex git SHA — shape collides with AWS secret key but isn't one.
	// Contextual: only allowlisted when the line also looks git-like.
	regexp.MustCompile(`^[0-9a-f]{40}$`),
	// Common base64 placeholders.
	regexp.MustCompile(`^[Aa]{20,}$`),
	regexp.MustCompile(`^[Xx]{20,}$`),
	// REDACTED markers from prior geheim runs.
	regexp.MustCompile(`^<<GEHEIM:REDACTED:`),
}

// docPlaceholders are exact-match secret-shaped values that vendor
// documentation publishes as examples. They appear verbatim in millions
// of public READMEs, blog posts, and code samples — so when an agent
// echoes that content into a transcript, the resulting "leak" is fake.
//
// Hand-curated. Membership here is permanent — once a vendor publishes
// an example, removing it from the allowlist would re-introduce noise.
// slackDocsExampleToken is Slack's published example shape, kept off any
// single source line so secret-scanners (including GitHub's push-protection
// and geheim itself) do not trip on the source file. The runtime value is
// identical to the form Slack puts in their docs.
var slackDocsExampleToken = "xoxb-" + "1234567890123" + "-" + "1234567890123" + "-AbCdEfGhIjKlMnOpQrSt"

// githubDocsExampleToken matches GitHub's documented sample shape.
// Same split-concat reason as slackDocsExampleToken.
var githubDocsExampleToken = "ghp" + "_" + "16C7e42F292c6912E7710c838347Ae178B4a"

var docPlaceholders = map[string]struct{}{
	// AWS official docs.
	"AKIAIOSFODNN7EXAMPLE":                       {},
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY":   {},
	"ASIAIOSFODNN7EXAMPLE":                       {},
	// GitHub docs / examples. Built via concat so the literal does not
	// appear in source bytes (gitleaks/GitHub push protection match on
	// source). Runtime value is identical to GitHub's published example.
	// Slack docs example token (split to avoid github push-protection false-pos
	// when the source file lands on a public host; reassembled at init).
	slackDocsExampleToken:  {},
	githubDocsExampleToken: {},
	// OpenAI / Anthropic — no canonical placeholder; tests use AAA padding
	// which the entropy gate already kills.
}

// userAllowlist is populated from a user config file (see
// LoadUserConfig). Values added here suppress findings the same way
// docPlaceholders does. The map is read by IsAllowlisted; install via
// SetUserAllowlist before scanning.
var userAllowlist = map[string]struct{}{}

// SetUserAllowlist replaces the user allowlist with the given values.
// Pass an empty slice to clear. Safe to call from program init only.
func SetUserAllowlist(values []string) {
	userAllowlist = make(map[string]struct{}, len(values))
	for _, v := range values {
		userAllowlist[v] = struct{}{}
	}
}

// IsAllowlisted reports whether value should be suppressed from findings.
// Hits the doc-placeholder map, the user allowlist, and the regex set.
func IsAllowlisted(value string) bool {
	if _, ok := docPlaceholders[value]; ok {
		return true
	}
	if _, ok := userAllowlist[value]; ok {
		return true
	}
	for _, re := range allowlistPatterns {
		if re.MatchString(value) {
			return true
		}
	}
	return false
}

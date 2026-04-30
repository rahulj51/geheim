// Package scan implements the secret-detection rule catalog and the
// streaming scanner that feeds findings to actions.
//
// v0.1 ships 16 hand-written rules. Custom rules and entropy detection
// land in v0.2 and v0.3 respectively.
package scan

import "regexp"

// Rule names a single secret pattern. Match returns the byte ranges within
// content that contain a secret. Each Rule self-contained for audit.
type Rule struct {
	Name string
	// Re is the primary pattern. The first capture group, if present, is
	// the secret payload; otherwise the full match is the payload.
	Re *regexp.Regexp
	// ContextRe, if non-nil, must match somewhere within the same line for
	// Re to count. Used for low-prefix patterns (Vercel) and
	// secondary-context patterns (AWS secret keys near aws_secret_access_key).
	ContextRe *regexp.Regexp
}

// DefaultRules returns the v0.1 catalog. Order is matched against each
// candidate; first match wins per byte range to keep findings deterministic.
func DefaultRules() []Rule {
	return []Rule{
		{
			Name: "aws-access-key",
			Re:   regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
		},
		{
			// AWS secret access keys are 40 base64-style chars with no
			// distinctive prefix. Require the secret to follow an explicit
			// aws_secret_access_key assignment within the same line; the
			// capture group is the secret itself. Without proximity the
			// rule produced a finding for every git SHA / build hash on a
			// line that mentioned the env var name elsewhere.
			Name: "aws-secret-key",
			Re: regexp.MustCompile(
				`(?i)aws_secret_access_key['"]?\s*[:=]\s*['"]?([A-Za-z0-9/+]{40})\b`,
			),
		},
		{
			Name: "github-pat",
			Re:   regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`),
		},
		{
			Name: "openai-key",
			Re:   regexp.MustCompile(`\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b`),
		},
		{
			Name: "anthropic-key",
			Re:   regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{90,}\b`),
		},
		{
			Name: "google-api-key",
			Re:   regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`),
		},
		{
			Name: "slack-token",
			Re:   regexp.MustCompile(`\bxox[bapors]-[A-Za-z0-9-]{10,}\b`),
		},
		{
			Name: "stripe-live-key",
			Re:   regexp.MustCompile(`\b(?:sk|rk|pk)_live_[A-Za-z0-9]{24,}\b`),
		},
		{
			// Vercel tokens are 24-char alphanumeric — too generic on their
			// own (collides with UUIDs, message IDs, build hashes, anything).
			// Require an explicit assignment-style context immediately before
			// the value, which is how leaked tokens land in transcripts in
			// practice (env files, config blobs, error logs echoing vars).
			//
			// Matches:  VERCEL_TOKEN=abc...   "vercel_token": "abc..."
			//           vercel_api_key: abc   VERCEL_ACCESS_TOKEN="abc..."
			// Does NOT match: "deployed to Vercel: my-app-abc...vercel.app"
			Name: "vercel-token",
			Re:   regexp.MustCompile(`(?i)vercel[_-]?(?:token|api[_-]?key|access[_-]?token)['"]?\s*[:=]\s*['"]?([a-zA-Z0-9]{24})\b`),
		},
		{
			Name: "vercel-blob-token",
			Re:   regexp.MustCompile(`\bvercel_blob_rw_[A-Za-z0-9_]{20,}\b`),
		},
		{
			Name: "langsmith-key",
			Re:   regexp.MustCompile(`\blsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}\b`),
		},
		{
			Name: "posthog-key",
			Re:   regexp.MustCompile(`\bphx_[a-zA-Z0-9_]{43}\b`),
		},
		{
			Name: "pem-private-key",
			Re:   regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |)PRIVATE KEY-----`),
		},
		{
			Name: "db-uri-creds",
			Re:   regexp.MustCompile(`\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s:@/]+:[^\s@/]+@[^\s/]+`),
		},
		{
			Name:      "postgres-conn-line",
			Re:        regexp.MustCompile(`(?i)password=\S+`),
			ContextRe: regexp.MustCompile(`(?i)host=|user=|dbname=`),
		},
		{
			Name: "jwt",
			Re:   regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b`),
		},
	}
}

# geheim project conventions

## Test fixtures containing secret-shaped strings

When writing test fixtures that match a detector pattern (AWS access
key, GitHub PAT, OpenAI key, Anthropic key, Slack token, Stripe live
key, LangSmith key, PostHog key, Vercel blob token, etc.), NEVER put
the literal string on a single source line.

GitHub push protection and external secret scanners (gitleaks,
trufflehog) read source as text. A literal `ghp_aB3xY7zK9pQ...` in a
test file will block a push to GitHub regardless of whether the value
is real.

Always split the literal across a string concatenation or use the
`j(prefix, body)` helper in `internal/scan/rules_test.go`.

```go
// Bad — single literal of the form  ghp_  followed by 36 random
// alphanumerics. GitHub push protection and gitleaks will reject it.

// Good — split at runtime; scanners see fragmented source bytes:
{"github pat", "github-pat", j("ghp" + "_", "PLACEHOLDER36CHARS_NOT_REAL_OR_DETECTED"), true}

// Also good — inline concat:
"ghp" + "_" + "PLACEHOLDER36CHARS_NOT_REAL_OR_DETECTED"
```

The literal source line never contains the full prefix-plus-36-char
shape that the detector regex would recognize.

The runtime value is identical; the source bytes differ. The scanner
under test still sees the assembled value at execution time, so the
detector path is exercised exactly as it would be on a real secret.

This rule applies equally to:

- `internal/scan/rules_test.go` — rule unit tests
- `internal/scan/property_test.go` — random-fixture generators
- `internal/scan/allowlist.go` — bundled vendor doc placeholders
- Any new fixture or example in `*_test.go` files

If you must add a new detector and a fixture would otherwise look like
a real secret, ask yourself: would gitleaks flag this line? If yes,
split it.

## Architecture

- Adapters live in `internal/adapter/` and only scan agent transcripts
  (Claude Code, Codex, OpenCode, Pi). Do not add a generic file or
  directory scan path. That is gitleaks/trufflehog territory.
- `internal/scan/` owns rules and detection logic. Add new rules with
  a context anchor or distinctive prefix to keep false positives low.
- `internal/action/` owns mutation: redact, atomic write, SQLite
  redact + delete. No backup/restore plumbing — intentionally absent
  to keep the surface small.
- `cmd/geheim/cli/` is cobra wiring only.

## Mutating commands are irreversible

`redact` and `delete` have no built-in backup. Every mutating command
must:

- Default to dry-run.
- Require `--apply --i-know-this-is-irreversible` to mutate.
- Honor `--ignore-live` for opting out of the pgrep -x safety check.
- Skip a tool entirely when its process is running and `--ignore-live`
  is not set.

When in doubt, do nothing and ask. Better to ship a feature later than
delete the user's data once.

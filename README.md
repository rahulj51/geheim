# geheim

Scan, redact, and delete leaked secrets in local AI coding-agent
transcripts (Claude Code, Codex, OpenCode, Pi).

> Status: alpha. Three commands: `scan` (read-only), `redact` (rewrite
> in place), `delete` (remove whole sessions). `redact` and `delete`
> are irreversible — no built-in backup.

## What it does

AI coding agents persist full session transcripts to disk. Those
transcripts often contain leaked secrets — env files dumped into context,
API keys pasted into chat, tool output echoing tokens. `geheim` finds
them and (optionally) rewrites them with redacted markers in place, or
removes the affected sessions entirely.

## Install

```sh
go install github.com/rahulj51/geheim/cmd/geheim@latest
```

The binary lands in `$GOBIN` if set, otherwise `$GOPATH/bin` (defaults
to `~/go/bin`). If that directory is not on your `PATH`, the `geheim`
command will not be found by your shell. Add it once:

```sh
# bash
echo 'export PATH="$(go env GOPATH)/bin:$PATH"' >> ~/.bashrc

# zsh
echo 'export PATH="$(go env GOPATH)/bin:$PATH"' >> ~/.zshrc

# then reload
source ~/.zshrc   # or ~/.bashrc
```

Verify:

```sh
which geheim
geheim version
```

(Pre-built signed releases not yet available.)

## Usage

```sh
geheim doctor                    # detected agents + paths
geheim scan                      # find secrets, read-only
geheim scan -v                   # per-finding details
geheim scan --json
geheim scan --tool codex,pi
geheim scan --limit 5            # stop after 5 findings (testing)

geheim redact                    # dry-run plan
geheim redact --apply --i-know-this-is-irreversible

geheim delete                            # dry-run plan: every matching session
geheim delete --sensitive-only           # scan first, only sessions with secrets
geheim delete --session ses_X            # only the named session(s); repeatable
geheim delete --apply --i-know-this-is-irreversible
```

## Common flags

| Flag | Short | Default | Notes |
|---|---|---|---|
| `--tool` | `-t` | all | comma-separated subset |
| `--skip` | `-s` | none | comma-separated exclusions |
| `--older-than` |  | `30d` | duration; `0` disables filter |
| `--limit N` | `-n` | unlimited | cap total findings; useful for testing |
| `--verbose` | `-v` | off | per-finding output |
| `--quiet` | `-q` | off | suppress progress |
| `--json` |  | off | machine-readable |
| `--ignore-live` |  | off | bypass live-process safety (DANGEROUS) |
| `--<tool>-dir` |  | auto | override discovery path per tool |

Dangerous flags (`--apply`, `--i-know-this-is-irreversible`, `--ignore-live`)
are intentionally long-form only — single keystrokes are too easy to fat-finger.

### `delete`-only flags

| Flag | Default | Notes |
|---|---|---|
| `--sensitive-only` | off | scan first; only delete sessions with detected secrets |
| `--session <id>` | none | delete only the named session(s); repeatable; ignores `--older-than` |

### `redact` / `delete` apply flags

| Flag | Default | Notes |
|---|---|---|
| `--apply` | off | actually mutate (default is dry-run) |
| `--i-know-this-is-irreversible` | off | required with `--apply` |

## Important: redact and delete are irreversible

There is no built-in backup or restore. If you care about the original
transcripts, copy them yourself before running:

```sh
cp -a ~/.codex                       ~/.codex.bak
cp -a ~/.claude                      ~/.claude.bak
cp -a ~/.pi                          ~/.pi.bak
cp -a ~/.local/share/opencode        ~/.opencode.bak
```

This is intentional. Backup/restore plumbing was prototyped and removed
to keep the surface small. May return in a later release.

## What `redact` writes

Each detected secret is replaced with a single token:

```
<<GEHEIM:REDACTED:<sha8>:<rule>>>
```

- `sha8` = first 8 hex chars of `sha256(secret_bytes)`. Same secret →
  same token; lets you spot reuse without storing the plaintext.
- `rule` = name of the detector that fired (e.g. `openai-key`,
  `aws-access-key`, `db-uri-creds`, `jwt`).

Example:

```jsonl
{"role":"user","content":"my key is sk-Kp9zR3xT...qS7o here"}
```
→
```jsonl
{"role":"user","content":"my key is <<GEHEIM:REDACTED:41235e47:openai-key>> here"}
```

## What `delete` does

Removes whole sessions and every artifact tied to them.

```sh
geheim delete --tool codex                          # all sessions matching --tool / --older-than
geheim delete --tool codex --sensitive-only         # scan first; only sessions with detected secrets
geheim delete --session ses_X --session ses_Y       # only the named sessions
```

For file-backed agents (Claude Code, Codex, Pi, OpenCode JSON storage)
the file is unlinked. For OpenCode SQLite, every matching row across
`message`, `part`, `session`, `todo`, `session_share`, `permission` is
DELETEd in one transaction; the .db file is then VACUUMed so the freed
pages do not retain plaintext.

## Coverage

| Tool | Scan | Redact | Delete |
|---|---|---|---|
| Claude Code | JSONL transcripts + todos | yes | yes |
| Codex | sessions + history + archived + logs | yes | yes |
| OpenCode (JSON storage) | session/message/part JSON files | yes | yes |
| OpenCode (SQLite) | message, part, session, todo, permission | yes | yes |
| Pi | session JSONL + session-map | yes | (file unlink only) |

## Detection

16 hand-written rules: AWS access/secret keys, GitHub PATs, OpenAI,
Anthropic, Google API, Slack, Stripe live, Vercel (assignment-form),
Vercel blob, LangSmith, PostHog, PEM private keys, DB connection URIs,
Postgres conn-line, JWT.

False-positive controls layered:

- **Vendor doc placeholders allowlisted** (`AKIAIOSFODNN7EXAMPLE`, etc.)
- **Shannon-entropy gate** (3.0 bits/char floor) drops padded
  placeholders
- **JSONL path-context awareness**: records whose `tool_use.input.file_path`
  or `command` points at `*_test.*`, `docs/`, `node_modules/`,
  `local-research/`, `vendor/`, fixtures, etc. are suppressed wholesale
  — kills the dominant false-positive shape (agents reading or writing
  their own test files)
- **Linear byte prefilter**: lines without any rule prefix skip the
  regex set entirely (~3× scan speedup on real corpora)

## Custom rules and allowlist

Add your own detectors and value-allowlist entries via a YAML file at
`~/.config/geheim/rules.yml` (or pass `--config <path>`).

```yaml
rules:
  - name: company-token
    pattern: 'comp_[a-z0-9]{32}'

  - name: jira-bearer
    pattern: '(?i)jira[-_]?token['"]?\s*[:=]\s*([A-Z0-9]{40})'
    context: '(?i)atlassian'      # optional; rule only fires when this also matches the line

allowlist:
  - 'AKIA_INTERNAL_FAKE_FIXTURE'  # exact-match values to suppress
```

- The `allowlist` is a list of **exact-match values** that should
  never be flagged, even when a rule matches them. Use it for known
  fake / fixture / placeholder values your team treats as safe (e.g.
  `AKIA_INTERNAL_FAKE_FIXTURE`, `sk-test-not-real`). Allowlist entries
  are case-sensitive byte-for-byte matches, not patterns. They run
  alongside the built-in vendor-doc placeholder allowlist (which
  already covers AWS docs `AKIAIOSFODNN7EXAMPLE`, GitHub docs
  `ghp_16C7e42F...`, the Slack docs token, etc.).
- Rule names are labels only — they appear in scan output and redact
  tokens but do not key against builtins. Custom rules are purely
  additive; you cannot replace a built-in rule.
- Pattern is any Go RE2 regex. The first capture group, when present,
  is the secret payload (used for entropy gating and SHA8 fingerprint).
- A regex that takes longer than 200ms on a 64KB synthetic input
  triggers a startup warning. Catastrophic patterns are dropped at
  the first sign of trouble.
- Adding any custom rules disables the linear byte prefilter for that
  run (it cannot know about your prefixes), so scans are slower but
  every rule is checked. Built-in rule throughput is unaffected when
  no custom rules are loaded.

A missing config file at the default location is not an error — the
built-in catalog is used.

## Live-process safety

`redact` and `delete` skip any tool whose process is currently running
(`pgrep -x`). Quit the agent before mutating its transcripts.

If `pgrep` matches a process that you know cannot corrupt the artifact
(e.g. `opencode` embedded inside Zed via ACP), pass `--ignore-live` to
override. The flag is documented as dangerous and emits a warning.

## Example session

```
$ geheim doctor
TOOL         DETECTED  ROOT                                    ENV               SESSIONS  LIVE
claude-code  yes       /Users/x/.claude                        CLAUDE_CONFIG_DIR=unset  946       idle
codex        yes       /Users/x/.codex                         CODEX_HOME=unset         32        idle
opencode     yes       /Users/x/.local/share/opencode          XDG_DATA_HOME=unset      278477    idle
pi           yes       /Users/x/.pi                            -                        80        idle

$ geheim scan --tool codex
Scanned 32 artifacts across 1 tools (4 sessions affected).
Findings: 46 secrets in 5 artifacts.
  codex: 46 findings in 5 artifacts

$ geheim redact --tool codex
Plan: redact 46 secrets in 5 files and 0 sqlite rows.

Dry run. Pass --apply --i-know-this-is-irreversible to rewrite files.
WARNING: redact has no backup or restore. Make a manual copy first.

$ cp -a ~/.codex ~/.codex.bak
$ geheim redact --tool codex --apply --i-know-this-is-irreversible
Redacted 5 files and 0 sqlite rows.
```

## Contributing

Pre-push hook scans the push range with `gitleaks` to keep accidental
secrets out of the repo (test fixtures matching detector patterns are
the recurring footgun — see `CLAUDE.md` for the split-string convention).

```sh
git clone https://github.com/rahulj51/geheim
cd geheim
make setup    # installs gitleaks (brew) + govulncheck, enables pre-push hook
```

`make setup` is idempotent. To re-enable the hook only:

```sh
make setup-hooks
```

The hook is no-op when gitleaks is not installed; it prints a one-line
hint and exits 0 rather than blocking developers who haven't opted in.

## License

MIT

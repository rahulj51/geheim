// Package cli builds the geheim cobra command tree.
package cli

import "github.com/spf13/cobra"

// Globals captures flags shared across subcommands.
type Globals struct {
	ClaudeDir   string
	CodexDir    string
	OpenCodeDir string
	PiDir       string
	Quiet       bool
	Verbose     bool
	JSON        bool
	OlderThan   string
	Tools       []string
	SkipTools   []string
	// Limit caps the number of findings processed across the whole run.
	// 0 (the default) disables the cap. Useful for fast iteration during
	// testing — bounded redact/delete preview without committing to the
	// full corpus.
	Limit int
	// ConfigPath points at a user YAML file that adds custom detection
	// rules and allowlist entries. Empty selects the default location
	// ($XDG_CONFIG_HOME/geheim/rules.yml or ~/.config/geheim/rules.yml).
	// A missing file at the default location is not an error.
	ConfigPath string
}

// NewRoot returns the cobra root command. version is rendered by `geheim version`.
func NewRoot(version string) *cobra.Command {
	g := &Globals{}
	root := &cobra.Command{
		Use:           "geheim",
		Short:         "Scan and redact leaked secrets in local AI agent transcripts",
		Long:          rootLongHelp,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	pf := root.PersistentFlags()
	pf.StringVar(&g.ClaudeDir, "claude-dir", "", "override Claude Code data directory")
	pf.StringVar(&g.CodexDir, "codex-dir", "", "override Codex data directory")
	pf.StringVar(&g.OpenCodeDir, "opencode-dir", "", "override OpenCode data directory")
	pf.StringVar(&g.PiDir, "pi-dir", "", "override Pi data directory")
	pf.BoolVarP(&g.Quiet, "quiet", "q", false, "suppress non-error output")
	pf.BoolVarP(&g.Verbose, "verbose", "v", false, "verbose output (per-finding details)")
	pf.BoolVar(&g.JSON, "json", false, "machine-readable JSON output")
	pf.StringVar(&g.OlderThan, "older-than", "30d", "age threshold (e.g. 30d, 90d, 720h)")
	pf.StringSliceVarP(&g.Tools, "tool", "t", nil, "scan only these tools (comma-separated)")
	pf.StringSliceVarP(&g.SkipTools, "skip", "s", nil, "skip these tools (comma-separated)")
	pf.IntVarP(&g.Limit, "limit", "n", 0, "stop after this many findings across the run (0 = no limit)")
	pf.StringVar(&g.ConfigPath, "config", "", "path to user rules.yml (default: ~/.config/geheim/rules.yml)")

	root.AddCommand(newDoctorCmd(g))
	root.AddCommand(newScanCmd(g))
	root.AddCommand(newRedactCmd(g))
	root.AddCommand(newDeleteCmd(g))
	root.AddCommand(newVersionCmd(version))

	return root
}

func newVersionCmd(version string) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print geheim version",
		Run: func(cmd *cobra.Command, args []string) {
			cmd.Println(version)
		},
	}
}

const rootLongHelp = `geheim finds and removes leaked secrets in transcripts written by
local AI coding agents (Claude Code, Codex, OpenCode, Pi).

Subcommands:
  doctor    show detected agent installations and discovery results
  scan      read-only scan, list secret findings
  version   print version

scan is read-only. redact and delete are irreversible — there is no
built-in backup. Make a manual copy of any transcript directory you
want to preserve before running --apply.`

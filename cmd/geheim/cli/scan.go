package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rahulj51/geheim/internal/adapter"
	"github.com/rahulj51/geheim/internal/scan"
	"github.com/spf13/cobra"
)

// progressEveryFiles bounds how many artifacts may be scanned silently
// before a progress line is forced. progressEveryDuration bounds the wall
// time between progress lines — important when individual artifacts are
// large (multi-megabyte JSONL takes seconds each), where a file-count
// threshold alone leaves the user staring at a frozen prompt.
const (
	progressEveryFiles    = 100
	progressEveryDuration = time.Second
)

func newScanCmd(g *Globals) *cobra.Command {
	return &cobra.Command{
		Use:   "scan",
		Short: "Scan agent transcripts for leaked secrets (read-only)",
		Long:  "scan walks every detected agent's transcript store and reports findings. It never writes to disk.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd.Context(), cmd.OutOrStdout(), g)
		},
	}
}

type fileFinding struct {
	Tool    string         `json:"tool"`
	Path    string         `json:"path"`
	Mtime   time.Time      `json:"mtime"`
	AgeDays int            `json:"age_days"`
	Hits    []scan.Finding `json:"hits"`
}

type scanReport struct {
	ScannedAt    time.Time     `json:"scanned_at"`
	Tools        []string      `json:"tools"`
	FilesScanned int           `json:"files_scanned"`
	Findings     []fileFinding `json:"findings"`
}

func runScan(ctx context.Context, out io.Writer, g *Globals) error {
	older, err := g.olderThanDuration()
	if err != nil {
		return err
	}
	_ = older // age filter is reported in output but enforcement is action-stage

	now := time.Now()
	report := scanReport{ScannedAt: now}

	// Progress goes to stderr so --json on stdout stays clean. Suppressed
	// when --quiet or --json so machine consumers and silent runs are not
	// noisy. tty-only carriage-return updates would be nicer; keep it
	// simple for v0.1.
	progress := !g.Quiet && !g.JSON
	pw := io.Discard
	if progress {
		pw = os.Stderr
	}
	scanner, err := buildScanner(g, pw)
	if err != nil {
		return err
	}

	for _, a := range g.activeAdapters() {
		if !a.Detected() {
			continue
		}
		report.Tools = append(report.Tools, a.Name())
		fmt.Fprintf(pw, "scanning %s ... discovering artifacts\n", a.Name())

		arts, err := a.Discover(ctx, adapter.Filter{Now: now})
		if err != nil {
			fmt.Fprintf(out, "geheim: %s discover error: %v\n", a.Name(), err)
		}
		fmt.Fprintf(pw, "scanning %s ... %d artifacts found\n", a.Name(), len(arts))

		toolStart := time.Now()
		toolHits := 0
		totalHits := 0
		for _, f := range report.Findings {
			totalHits += len(f.Hits)
		}
		lastProgress := toolStart
		hitLimit := false
		for i, art := range arts {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if g.Limit > 0 && totalHits >= g.Limit {
				fmt.Fprintf(pw, "  hit --limit %d, stopping early\n", g.Limit)
				hitLimit = true
				break
			}
			report.FilesScanned++
			if progress {
				dueByCount := (i+1)%progressEveryFiles == 0
				dueByTime := time.Since(lastProgress) >= progressEveryDuration
				if dueByCount || dueByTime {
					fmt.Fprintf(pw, "  %s: %d/%d (%d findings so far)\n",
						a.Name(), i+1, len(arts), toolHits)
					lastProgress = time.Now()
				}
			}
			hits, err := scanArtifact(scanner, a, art)
			if err != nil || len(hits) == 0 {
				continue
			}
			// Cap per-artifact hits if we'd exceed the global limit.
			if g.Limit > 0 {
				remaining := g.Limit - totalHits
				if remaining < len(hits) {
					hits = hits[:remaining]
				}
			}
			toolHits += len(hits)
			totalHits += len(hits)
			report.Findings = append(report.Findings, fileFinding{
				Tool:    a.Name(),
				Path:    art.Path,
				Mtime:   art.Mtime,
				AgeDays: int(now.Sub(art.Mtime).Hours() / 24),
				Hits:    hits,
			})
		}
		if hitLimit {
			break
		}
		fmt.Fprintf(pw, "  %s done: %d artifacts, %d findings, %s\n",
			a.Name(), len(arts), toolHits, time.Since(toolStart).Round(time.Millisecond))
	}

	sort.Slice(report.Findings, func(i, j int) bool {
		return report.Findings[i].Path < report.Findings[j].Path
	})

	if g.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(report)
	}
	return printHuman(out, report, g.Verbose)
}

func scanArtifact(s *scan.Scanner, a adapter.Adapter, art adapter.Artifact) ([]scan.Finding, error) {
	rc, err := a.Open(art)
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	switch art.Format {
	case adapter.FormatJSONL, adapter.FormatText:
		return s.ScanLines(rc)
	default:
		return s.ScanAll(rc)
	}
}

func printHuman(out io.Writer, r scanReport, verbose bool) error {
	if r.FilesScanned == 0 {
		fmt.Fprintln(out, "No agent transcripts detected. Run `geheim doctor` to verify discovery.")
		return nil
	}

	totalHits := 0
	perTool := map[string]struct{ files, hits int }{}
	sessionsHit := map[string]struct{}{}
	for _, f := range r.Findings {
		s := perTool[f.Tool]
		s.files++
		s.hits += len(f.Hits)
		perTool[f.Tool] = s
		totalHits += len(f.Hits)
		// Group findings by their owning session for the summary line.
		// Synthetic db: paths use the session id directly; file-backed
		// artifacts use the path's parent directory, which carries the
		// session id for codex/pi/opencode JSON storage and the project
		// slug for claude-code. Good enough for a single number.
		sessionsHit[fmt.Sprintf("%s:%s", f.Tool, sessionKey(f.Path))] = struct{}{}
	}

	fmt.Fprintf(out, "Scanned %d artifacts across %d tools (%d sessions affected).\n",
		r.FilesScanned, len(r.Tools), len(sessionsHit))
	fmt.Fprintf(out, "Findings: %d secrets in %d artifacts.\n", totalHits, len(r.Findings))
	for _, t := range r.Tools {
		s := perTool[t]
		fmt.Fprintf(out, "  %-12s %d findings in %d artifacts\n", t+":", s.hits, s.files)
	}

	if !verbose {
		if totalHits > 0 {
			fmt.Fprintln(out, "\nRun with -v for details, or `geheim redact` to plan a rewrite.")
		}
		return nil
	}

	fmt.Fprintln(out)
	for _, f := range r.Findings {
		short := shortPath(f.Path)
		fmt.Fprintf(out, "%s  (%d days old, %s)\n", short, f.AgeDays, f.Tool)
		for _, h := range f.Hits {
			if h.Line > 0 {
				fmt.Fprintf(out, "  - line %d: %s (sha8=%s)\n", h.Line, h.Rule, h.SHA8)
			} else {
				fmt.Fprintf(out, "  - offset %d: %s (sha8=%s)\n", h.Offset, h.Rule, h.SHA8)
			}
		}
	}
	return nil
}

// sessionKey extracts a session-grouping token from an artifact path.
// For SQLite artifacts ("db:message.data[ses_X]") it uses the row id;
// for file-backed paths it uses the parent directory, which carries
// the session id for codex/pi/opencode JSON storage and the project
// slug for claude-code. Cheap heuristic, good enough for a per-tool
// session-count summary.
func sessionKey(p string) string {
	if strings.HasPrefix(p, "db:") {
		if i := strings.Index(p, "["); i > 0 {
			if j := strings.Index(p[i:], "]"); j > 0 {
				return p[i+1 : i+j]
			}
		}
		return p
	}
	return filepath.Dir(p)
}

// shortPath replaces leading $HOME with ~ for filesystem paths. Synthetic
// non-filesystem paths (the "db:<table>.<column>[<id>]" form used for
// SQLite rows) are returned verbatim — they are not paths and must not
// go through filepath.Abs, which would prefix them with the cwd.
func shortPath(p string) string {
	if strings.HasPrefix(p, "db:") {
		return p
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	home, err := homeDir()
	if err != nil || home == "" {
		return abs
	}
	if rel, err := filepath.Rel(home, abs); err == nil && len(rel) > 0 && rel[0] != '.' {
		return "~/" + rel
	}
	return abs
}

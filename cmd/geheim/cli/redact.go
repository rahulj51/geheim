package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/rahulj51/geheim/internal/action"
	"github.com/rahulj51/geheim/internal/adapter"
	"github.com/rahulj51/geheim/internal/scan"
	"github.com/spf13/cobra"
)

func newRedactCmd(g *Globals) *cobra.Command {
	var apply bool
	var iKnow bool
	var ignoreLive bool
	cmd := &cobra.Command{
		Use:   "redact",
		Short: "Replace detected secrets with redacted markers (irreversible)",
		Long: `Redact rewrites every detected secret in place with a token of the
form <<GEHEIM:REDACTED:<sha8>:<rule>>>.

Without --apply, the command prints a plan and exits 0. With --apply,
the rewrite is performed immediately. Live agents (claude, codex,
opencode, pi) are skipped automatically — quit them first to redact
their transcripts.

Use --ignore-live only when you are certain the matched process will
not write the artifact you're touching (for example, an editor
embedding the agent as a sub-process that has gone idle). Bypassing
this safety can corrupt a transcript the agent is appending to.

THIS OPERATION IS IRREVERSIBLE. Backups and restore are intentionally
left out to keep the tool's surface small. Make a manual copy of any
transcript directory you care about before running --apply.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if iKnow && !apply {
				return fmt.Errorf("--i-know-this-is-irreversible only meaningful with --apply")
			}
			if apply && !iKnow {
				return fmt.Errorf("redact --apply requires --i-know-this-is-irreversible")
			}
			return runRedact(cmd.Context(), cmd.OutOrStdout(), g, apply, ignoreLive)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&apply, "apply", false, "actually rewrite files (default: dry-run)")
	f.BoolVar(&iKnow, "i-know-this-is-irreversible", false, "required with --apply; acknowledges no backup is taken")
	f.BoolVar(&ignoreLive, "ignore-live", false, "bypass live-process safety check (DANGEROUS)")
	return cmd
}

func runRedact(ctx context.Context, out io.Writer, g *Globals, apply, ignoreLive bool) error {
	older, err := g.olderThanDuration()
	if err != nil {
		return err
	}
	now := time.Now()
	progress := !g.Quiet && !g.JSON
	pw := io.Discard
	if progress {
		pw = os.Stderr
	}
	scanner, err := buildScanner(g, pw)
	if err != nil {
		return err
	}

	type plannedFile struct {
		tool    string
		path    string
		ageDays int
		hits    []scan.Finding
		raw     []byte
	}
	type plannedRow struct {
		tool    string
		display string
		ageDays int
		hits    []scan.Finding
		raw     []byte
		extras  *adapter.SQLiteRowExtras
	}
	var plan []plannedFile
	var rowPlan []plannedRow
	rowsByDB := map[string]bool{} // dbPath → seen, used for VACUUM accounting
	totalHits := 0
	skippedLive := 0
	skippedYoung := 0
	skippedUnredactable := 0

	for _, a := range g.activeAdapters() {
		if !a.Detected() {
			continue
		}
		live, liveErr := a.IsLive()
		// Fail-safe: an exec error from pgrep means we cannot prove the
		// agent is idle. Treat as live unless --ignore-live.
		if liveErr != nil && !ignoreLive {
			skippedLive++
			fmt.Fprintf(pw, "skipping %s: cannot verify process state (%v); use --ignore-live to override\n", a.Name(), liveErr)
			continue
		}
		if live && !ignoreLive {
			skippedLive++
			fmt.Fprintf(pw, "skipping %s: live process detected (use --ignore-live to override)\n", a.Name())
			continue
		}
		if live && ignoreLive {
			fmt.Fprintf(pw, "WARNING: %s process detected; --ignore-live in effect\n", a.Name())
		}
		fmt.Fprintf(pw, "scanning %s ... discovering artifacts\n", a.Name())
		arts, derr := a.Discover(ctx, adapter.Filter{Now: now})
		if derr != nil {
			fmt.Fprintf(pw, "  %s discover error: %v\n", a.Name(), derr)
		}
		fmt.Fprintf(pw, "scanning %s ... %d artifacts found\n", a.Name(), len(arts))
		toolStart := time.Now()
		toolHits := 0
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
			if progress {
				dueByCount := (i+1)%progressEveryFiles == 0
				dueByTime := time.Since(lastProgress) >= progressEveryDuration
				if dueByCount || dueByTime {
					fmt.Fprintf(pw, "  %s: %d/%d (%d findings so far)\n",
						a.Name(), i+1, len(arts), toolHits)
					lastProgress = time.Now()
				}
			}
			// Age filter is enforced at the redact stage.
			if older > 0 && now.Sub(art.Mtime) < older {
				skippedYoung++
				continue
			}
			rc, oerr := a.Open(art)
			if oerr != nil {
				continue
			}
			data, rerr := io.ReadAll(rc)
			rc.Close()
			if rerr != nil {
				continue
			}
			hits := scanFromBytes(scanner, art, data)
			if len(hits) == 0 {
				continue
			}
			toolHits += len(hits)
			// Cap per-artifact hits if we'd exceed the global limit.
			if g.Limit > 0 {
				remaining := g.Limit - totalHits
				if remaining < len(hits) {
					hits = hits[:remaining]
				}
			}

			if art.Format == adapter.FormatSQLite {
				extras, ok := art.Extras.(*adapter.SQLiteRowExtras)
				if !ok || extras == nil {
					continue
				}
				if !extras.Redactable {
					skippedUnredactable += len(hits)
					continue
				}
				rowPlan = append(rowPlan, plannedRow{
					tool:    a.Name(),
					display: art.Path,
					ageDays: int(now.Sub(art.Mtime).Hours() / 24),
					hits:    hits,
					raw:     data,
					extras:  extras,
				})
				rowsByDB[extras.DBPath] = true
				totalHits += len(hits)
				continue
			}

			plan = append(plan, plannedFile{
				tool:    a.Name(),
				path:    art.Path,
				ageDays: int(now.Sub(art.Mtime).Hours() / 24),
				hits:    hits,
				raw:     data,
			})
			totalHits += len(hits)
		}
		fmt.Fprintf(pw, "  %s done: %d artifacts, %d findings, %s\n",
			a.Name(), len(arts), toolHits, time.Since(toolStart).Round(time.Millisecond))
		if hitLimit {
			break
		}
	}

	fmt.Fprintf(out, "Plan: redact %d secrets in %d files and %d sqlite rows.\n",
		totalHits, len(plan), len(rowPlan))
	if skippedLive > 0 {
		fmt.Fprintf(out, "  %d tool(s) skipped: live process detected.\n", skippedLive)
	}
	if skippedYoung > 0 {
		fmt.Fprintf(out, "  %d artifact(s) skipped: newer than %s.\n", skippedYoung, g.OlderThan)
	}
	if skippedUnredactable > 0 {
		fmt.Fprintf(out, "  %d sqlite finding(s) skipped: composite-key tables not redactable.\n", skippedUnredactable)
	}
	if g.Verbose {
		for _, p := range plan {
			fmt.Fprintf(out, "  - %s  (%d days, %s, %d findings)\n", p.path, p.ageDays, p.tool, len(p.hits))
		}
		for _, r := range rowPlan {
			fmt.Fprintf(out, "  - %s  (%d days, %s, %d findings)\n", r.display, r.ageDays, r.tool, len(r.hits))
		}
	}
	if !apply {
		fmt.Fprintln(out, "\nDry run. Pass --apply --i-know-this-is-irreversible to rewrite files.")
		fmt.Fprintln(out, "WARNING: redact has no backup or restore. Make a manual copy first.")
		return nil
	}

	// Apply phase: file-backed artifacts first.
	// Re-check live processes immediately before mutating. The earlier
	// per-tool check fired during discovery; an agent could have started
	// in the gap between then and now. Closes most of the TOCTOU window
	// without holding a lock for the duration of the scan.
	liveNow := map[string]bool{}
	for _, a := range g.activeAdapters() {
		if !a.Detected() {
			continue
		}
		live, liveErr := a.IsLive()
		if (live || liveErr != nil) && !ignoreLive {
			liveNow[a.Name()] = true
		}
	}
	rewrote := 0
	for _, p := range plan {
		if liveNow[p.tool] {
			fmt.Fprintf(out, "skip %s: %s went live before apply\n", p.path, p.tool)
			continue
		}
		matches := make([]action.Match, 0, len(p.hits))
		for _, h := range p.hits {
			matches = append(matches, action.Match{
				Offset: h.Offset,
				Length: h.Length,
				Rule:   h.Rule,
			})
		}
		newBytes := action.ApplyRedactions(p.raw, matches)
		if err := action.AtomicWriteFile(p.path, newBytes); err != nil {
			fmt.Fprintf(out, "skip %s: write failed: %v\n", p.path, err)
			continue
		}
		rewrote++
	}

	// SQLite rows: build a single batch per database so the transaction
	// covers everything we touch. Edits are computed in memory; the
	// commit lands as one operation per .db file.
	rowsRewritten := 0
	editsByDB := map[string][]action.SQLiteEdit{}
	for _, r := range rowPlan {
		if liveNow[r.tool] {
			fmt.Fprintf(out, "skip %s: %s went live before apply\n", r.display, r.tool)
			continue
		}
		matches := make([]action.Match, 0, len(r.hits))
		for _, h := range r.hits {
			matches = append(matches, action.Match{
				Offset: h.Offset,
				Length: h.Length,
				Rule:   h.Rule,
			})
		}
		newBytes := action.ApplyRedactions(r.raw, matches)
		editsByDB[r.extras.DBPath] = append(editsByDB[r.extras.DBPath], action.SQLiteEdit{
			Table:   r.extras.Table,
			Column:  r.extras.Column,
			IDCol:   r.extras.IDCol,
			RowID:   r.extras.RowID,
			NewData: newBytes,
		})
	}
	for db, edits := range editsByDB {
		fmt.Fprintf(pw, "redacting %d rows in %s ...\n", len(edits), db)
		if err := action.RedactSQLiteRows(ctx, db, edits); err != nil {
			fmt.Fprintf(out, "sqlite redact %s failed: %v\n", db, err)
			continue
		}
		rowsRewritten += len(edits)
	}

	fmt.Fprintf(out, "\nRedacted %d files and %d sqlite rows.\n", rewrote, rowsRewritten)
	return nil
}

func scanFromBytes(s *scan.Scanner, art adapter.Artifact, data []byte) []scan.Finding {
	switch art.Format {
	case adapter.FormatJSONL, adapter.FormatText:
		hits, _ := s.ScanLines(bytesReader(data))
		return hits
	default:
		hits, _ := s.ScanAll(bytesReader(data))
		return hits
	}
}

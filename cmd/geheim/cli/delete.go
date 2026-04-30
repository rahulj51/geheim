package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/rahulj51/geheim/internal/action"
	"github.com/rahulj51/geheim/internal/adapter"
	"github.com/spf13/cobra"
)

func newDeleteCmd(g *Globals) *cobra.Command {
	var apply bool
	var iKnow bool
	var ignoreLive bool
	var sensitiveOnly bool
	var sessionIDs []string
	cmd := &cobra.Command{
		Use:   "delete",
		Short: "Delete sessions",
		Long: `delete removes whole sessions and all artifacts tied to them.

Three modes:

  default                     delete every session matching the global
                              filters (--tool / --skip / --older-than)
                              without inspecting content
  --sensitive-only            scan first; delete only sessions in which
                              at least one secret was detected
  --session <id> [--session ...]
                              delete the named sessions only; repeatable;
                              ignores --older-than

For file-backed agents this means os.Remove on the JSONL transcript and
any subagent files. For OpenCode SQLite, matching rows across message,
part, session, todo, session_share, permission are deleted in one
transaction; the .db is then VACUUMed so freed pages do not retain
plaintext.

THE OPERATION IS IRREVERSIBLE. There is no backup.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if iKnow && !apply {
				return fmt.Errorf("--i-know-this-is-irreversible only meaningful with --apply")
			}
			if apply && !iKnow {
				return fmt.Errorf("delete --apply requires --i-know-this-is-irreversible")
			}
			if sensitiveOnly && len(sessionIDs) > 0 {
				return fmt.Errorf("--sensitive-only and --session are mutually exclusive")
			}
			if len(sessionIDs) > 0 {
				return runDeleteBySession(cmd.Context(), cmd.OutOrStdout(), g, sessionIDs, apply, ignoreLive)
			}
			if sensitiveOnly {
				return runDelete(cmd.Context(), cmd.OutOrStdout(), g, apply, ignoreLive)
			}
			return runDeleteAll(cmd.Context(), cmd.OutOrStdout(), g, apply, ignoreLive)
		},
	}
	f := cmd.Flags()
	f.BoolVar(&apply, "apply", false, "actually delete (default: dry-run)")
	f.BoolVar(&iKnow, "i-know-this-is-irreversible", false, "required with --apply")
	f.BoolVar(&ignoreLive, "ignore-live", false, "bypass live-process safety check (DANGEROUS)")
	f.BoolVar(&sensitiveOnly, "sensitive-only", false, "scan first; delete only sessions containing detected secrets")
	f.StringSliceVar(&sessionIDs, "session", nil, "delete only the named session id(s); repeatable")
	return cmd
}

// deleteGroup is one (tool, session) pair targeted for deletion.
// Shared by the scan-driven and scan-free delete modes so all of them
// flow through the same executeDelete bottom half.
type deleteGroup struct {
	tool      string
	session   string
	filePaths map[string]struct{}
	sqliteDB  string
}

// runDeleteAll wipes every session matching the global tool / age
// filters without ever opening artifact contents. Used by `delete --all`.
//
// The discovery pass still runs (so we know which sessions exist), but
// no regex is executed, no scanner is constructed, and no per-finding
// bookkeeping is required. It is therefore much faster than the
// scan-then-act default mode on large corpora.
func runDeleteAll(ctx context.Context, out io.Writer, g *Globals, apply, ignoreLive bool) error {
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

	groups := map[string]*deleteGroup{}
	skippedYoung := 0
	skippedLive := 0

	for _, a := range g.activeAdapters() {
		if !a.Detected() {
			continue
		}
		live, liveErr := a.IsLive()
		if liveErr != nil && !ignoreLive {
			skippedLive++
			fmt.Fprintf(pw, "skipping %s: cannot verify process state (%v); use --ignore-live to override\n", a.Name(), liveErr)
			continue
		}
		if live && !ignoreLive {
			skippedLive++
			fmt.Fprintf(pw, "skipping %s: live process detected\n", a.Name())
			continue
		}
		fmt.Fprintf(pw, "discovering %s ...\n", a.Name())
		arts, _ := a.Discover(ctx, adapter.Filter{Now: now})
		for _, art := range arts {
			if older > 0 && now.Sub(art.Mtime) < older {
				skippedYoung++
				continue
			}
			key := a.Name() + "|" + art.Session
			gr, ok := groups[key]
			if !ok {
				gr = &deleteGroup{tool: a.Name(), session: art.Session, filePaths: map[string]struct{}{}}
				groups[key] = gr
			}
			if art.Format == adapter.FormatSQLite {
				if extras, ok := art.Extras.(*adapter.SQLiteRowExtras); ok && extras != nil {
					gr.sqliteDB = extras.DBPath
				}
				continue
			}
			gr.filePaths[art.Path] = struct{}{}
		}
	}

	return executeDelete(ctx, out, pw, g, groups, apply, skippedLive, skippedYoung, "all", nil)
}

// runDeleteBySession deletes a fixed set of session ids. No discovery
// of additional sessions and no scan; we only enumerate artifacts that
// belong to one of the targeted ids.
func runDeleteBySession(ctx context.Context, out io.Writer, g *Globals, sessionIDs []string, apply, ignoreLive bool) error {
	now := time.Now()
	progress := !g.Quiet && !g.JSON
	pw := io.Discard
	if progress {
		pw = os.Stderr
	}

	target := map[string]bool{}
	for _, id := range sessionIDs {
		target[id] = true
	}

	groups := map[string]*deleteGroup{}
	skippedLive := 0

	for _, a := range g.activeAdapters() {
		if !a.Detected() {
			continue
		}
		live, liveErr := a.IsLive()
		if liveErr != nil && !ignoreLive {
			skippedLive++
			fmt.Fprintf(pw, "skipping %s: cannot verify process state (%v); use --ignore-live to override\n", a.Name(), liveErr)
			continue
		}
		if live && !ignoreLive {
			skippedLive++
			fmt.Fprintf(pw, "skipping %s: live process detected\n", a.Name())
			continue
		}
		fmt.Fprintf(pw, "discovering %s ...\n", a.Name())
		arts, _ := a.Discover(ctx, adapter.Filter{Now: now})
		for _, art := range arts {
			if !target[art.Session] {
				continue
			}
			key := a.Name() + "|" + art.Session
			gr, ok := groups[key]
			if !ok {
				gr = &deleteGroup{tool: a.Name(), session: art.Session, filePaths: map[string]struct{}{}}
				groups[key] = gr
			}
			if art.Format == adapter.FormatSQLite {
				if extras, ok := art.Extras.(*adapter.SQLiteRowExtras); ok && extras != nil {
					gr.sqliteDB = extras.DBPath
				}
				continue
			}
			gr.filePaths[art.Path] = struct{}{}
		}
	}

	return executeDelete(ctx, out, pw, g, groups, apply, skippedLive, 0, "by-session", sessionIDs)
}

// executeDelete is the shared apply-or-dry-run path used by both
// runDeleteAll and runDeleteBySession. It mirrors the bottom half of
// the scan-driven runDelete so all delete modes produce identical
// output and behavior.
func executeDelete(
	ctx context.Context,
	out io.Writer,
	pw io.Writer,
	g *Globals,
	groups map[string]*deleteGroup,
	apply bool,
	skippedLive, skippedYoung int,
	mode string,
	requestedIDs []string,
) error {
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	totalFiles := 0
	for _, k := range keys {
		totalFiles += len(groups[k].filePaths)
	}
	fmt.Fprintf(out, "Plan: delete %d sessions (%d file(s) + matching DB rows). [mode=%s]\n",
		len(groups), totalFiles, mode)
	if skippedLive > 0 {
		fmt.Fprintf(out, "  %d tool(s) skipped: live process detected.\n", skippedLive)
	}
	if skippedYoung > 0 {
		fmt.Fprintf(out, "  %d artifact(s) skipped: newer than %s.\n", skippedYoung, g.OlderThan)
	}
	if mode == "by-session" && len(groups) < len(requestedIDs) {
		fmt.Fprintf(out, "  warning: %d session id(s) not found.\n", len(requestedIDs)-len(groups))
	}
	if g.Verbose {
		for _, k := range keys {
			gr := groups[k]
			fmt.Fprintf(out, "  - %s session %s  (%d files)\n", gr.tool, gr.session, len(gr.filePaths))
		}
	}
	if !apply {
		fmt.Fprintln(out, "\nDry run. Pass --apply --i-know-this-is-irreversible to delete.")
		fmt.Fprintln(out, "WARNING: delete is irreversible and has no backup.")
		return nil
	}

	type perSession struct {
		filesOK bool // every os.Remove succeeded (vacuously true if no files)
		needsDB bool // session has SQLite rows that must DELETE successfully
		db      string
	}
	state := make(map[string]*perSession, len(keys))

	deletedFiles := 0
	failedFiles := 0
	dbDeletes := map[string][]action.SessionDelete{}
	for _, k := range keys {
		gr := groups[k]
		st := &perSession{filesOK: true}
		state[k] = st
		for path := range gr.filePaths {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				fmt.Fprintf(out, "skip %s: remove failed: %v\n", path, err)
				failedFiles++
				st.filesOK = false
				continue
			}
			deletedFiles++
		}
		if gr.sqliteDB != "" && gr.session != "" {
			st.needsDB = true
			st.db = gr.sqliteDB
			for _, t := range opencodeSessionTables {
				dbDeletes[gr.sqliteDB] = append(dbDeletes[gr.sqliteDB], action.SessionDelete{
					Table:      t.table,
					SessionCol: t.sessionCol,
					SessionID:  gr.session,
				})
			}
		}
	}

	failedDBs := map[string]bool{}
	dbFailed := 0
	for db, deletes := range dbDeletes {
		fmt.Fprintf(pw, "deleting %d row-groups in %s ...\n", len(deletes), db)
		if err := action.DeleteSQLiteSessions(ctx, db, deletes); err != nil {
			fmt.Fprintf(out, "sqlite delete %s failed: %v\n", db, err)
			dbFailed++
			failedDBs[db] = true
			continue
		}
	}

	deletedSessions := 0
	for _, k := range keys {
		st := state[k]
		if !st.filesOK {
			continue
		}
		if st.needsDB && failedDBs[st.db] {
			continue
		}
		deletedSessions++
	}

	if failedFiles == 0 && dbFailed == 0 {
		fmt.Fprintf(out, "\nDeleted %d sessions (%d files + db rows).\n", deletedSessions, deletedFiles)
		return nil
	}
	fmt.Fprintf(out, "\nDeleted %d of %d sessions; %d files unremovable; %d sqlite batches failed.\n",
		deletedSessions, len(groups), failedFiles, dbFailed)
	return fmt.Errorf("delete completed with errors")
}

// scannableSessionMeta names the table-level metadata the delete path
// needs to nuke an entire OpenCode session. Lives next to the action
// to keep cli/redact and cli/delete decoupled from adapter internals.
type sessionMeta struct {
	table      string
	sessionCol string
}

var opencodeSessionTables = []sessionMeta{
	{"part", "session_id"},
	{"message", "session_id"},
	{"todo", "session_id"},
	{"session_share", "session_id"},
	{"session", "id"},
}

func runDelete(ctx context.Context, out io.Writer, g *Globals, apply, ignoreLive bool) error {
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

	// Group by (tool, session). One session = one delete unit.
	type sessionGroup struct {
		tool      string
		session   string
		filePaths map[string]struct{}
		sqliteDB  string // populated when any artifact is FormatSQLite
		findings  int
		ageDays   int // age of newest artifact in the group
	}
	groups := map[string]*sessionGroup{}
	skippedLive := 0
	skippedYoung := 0
	totalFindings := 0

	for _, a := range g.activeAdapters() {
		if !a.Detected() {
			continue
		}
		live, liveErr := a.IsLive()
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
			if g.Limit > 0 && totalFindings >= g.Limit {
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
			key := a.Name() + "|" + art.Session
			gr, ok := groups[key]
			if !ok {
				gr = &sessionGroup{tool: a.Name(), session: art.Session, filePaths: map[string]struct{}{}}
				groups[key] = gr
			}
			gr.findings += len(hits)
			ageDays := int(now.Sub(art.Mtime).Hours() / 24)
			if ageDays > gr.ageDays {
				gr.ageDays = ageDays
			}
			if art.Format == adapter.FormatSQLite {
				if extras, ok := art.Extras.(*adapter.SQLiteRowExtras); ok && extras != nil {
					gr.sqliteDB = extras.DBPath
				}
				totalFindings += len(hits)
				toolHits += len(hits)
				continue
			}
			gr.filePaths[art.Path] = struct{}{}
			totalFindings += len(hits)
			toolHits += len(hits)
		}
		fmt.Fprintf(pw, "  %s done: %d artifacts, %d findings, %s\n",
			a.Name(), len(arts), toolHits, time.Since(toolStart).Round(time.Millisecond))
		if hitLimit {
			break
		}
	}

	// Stable order for output.
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	totalFiles := 0
	for _, k := range keys {
		totalFiles += len(groups[k].filePaths)
	}
	fmt.Fprintf(out, "Plan: delete %d sessions (%d file(s) + matching DB rows).\n", len(groups), totalFiles)
	if skippedLive > 0 {
		fmt.Fprintf(out, "  %d tool(s) skipped: live process detected.\n", skippedLive)
	}
	if skippedYoung > 0 {
		fmt.Fprintf(out, "  %d artifact(s) skipped: newer than %s.\n", skippedYoung, g.OlderThan)
	}
	if g.Verbose {
		for _, k := range keys {
			gr := groups[k]
			fmt.Fprintf(out, "  - %s session %s  (%d days, %d findings)\n", gr.tool, gr.session, gr.ageDays, gr.findings)
		}
	}
	if !apply {
		fmt.Fprintln(out, "\nDry run. Pass --apply --i-know-this-is-irreversible to delete.")
		fmt.Fprintln(out, "WARNING: delete is irreversible and has no backup.")
		return nil
	}

	// Apply phase.
	type perSession struct {
		filesOK bool // every os.Remove succeeded (vacuously true if no files)
		needsDB bool // session has SQLite rows that must DELETE successfully
		db      string
	}
	state := make(map[string]*perSession, len(keys))

	deletedFiles := 0
	failedFiles := 0
	dbDeletes := map[string][]action.SessionDelete{}
	for _, k := range keys {
		gr := groups[k]
		st := &perSession{filesOK: true}
		state[k] = st
		for path := range gr.filePaths {
			if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
				fmt.Fprintf(out, "skip %s: remove failed: %v\n", path, err)
				failedFiles++
				st.filesOK = false
				continue
			}
			deletedFiles++
		}
		if gr.sqliteDB != "" && gr.session != "" {
			st.needsDB = true
			st.db = gr.sqliteDB
			for _, t := range opencodeSessionTables {
				dbDeletes[gr.sqliteDB] = append(dbDeletes[gr.sqliteDB], action.SessionDelete{
					Table:      t.table,
					SessionCol: t.sessionCol,
					SessionID:  gr.session,
				})
			}
		}
	}

	failedDBs := map[string]bool{}
	dbFailed := 0
	for db, deletes := range dbDeletes {
		fmt.Fprintf(pw, "deleting %d row-groups in %s ...\n", len(deletes), db)
		if err := action.DeleteSQLiteSessions(ctx, db, deletes); err != nil {
			fmt.Fprintf(out, "sqlite delete %s failed: %v\n", db, err)
			dbFailed++
			failedDBs[db] = true
			continue
		}
	}

	deletedSessions := 0
	for _, k := range keys {
		st := state[k]
		if !st.filesOK {
			continue
		}
		if st.needsDB && failedDBs[st.db] {
			continue
		}
		deletedSessions++
	}

	if failedFiles == 0 && dbFailed == 0 {
		fmt.Fprintf(out, "\nDeleted %d sessions (%d files + db rows).\n", deletedSessions, deletedFiles)
		return nil
	}
	fmt.Fprintf(out, "\nDeleted %d of %d sessions; %d files unremovable; %d sqlite batches failed.\n",
		deletedSessions, len(groups), failedFiles, dbFailed)
	return fmt.Errorf("delete completed with errors")
}

// Command geheim scans, redacts, and deletes leaked secrets in local
// AI coding-agent transcripts.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/rahulj51/geheim/cmd/geheim/cli"
)

// version is set via -ldflags at build time (Makefile path) or
// resolved from runtime build info (go install path). Falls back to
// "dev" when neither yields a value.
var version = "dev"

// resolveVersion picks the most informative version string available.
// Order:
//  1. ldflags-set value (set by `make build` from `git describe`)
//  2. debug.ReadBuildInfo().Main.Version (set by `go install <module>@<ver>`)
//  3. "dev"
func resolveVersion() string {
	if version != "dev" && version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := info.Main.Version; v != "" && v != "(devel)" {
			return v
		}
	}
	return "dev"
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	root := cli.NewRoot(resolveVersion())
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "geheim:", err)
		os.Exit(1)
	}
}

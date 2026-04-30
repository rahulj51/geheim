package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/rahulj51/geheim/internal/adapter"
	"github.com/spf13/cobra"
)

func newDoctorCmd(g *Globals) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Show detected agent installations and discovered session counts",
		Long:  "doctor is a non-mutating diagnostic. It prints the resolved storage path for each supported tool, whether the tool was detected, and how many session artifacts were found.",
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDoctor(cmd.Context(), cmd.OutOrStdout(), g)
		},
	}
}

type doctorReport struct {
	Tool     string `json:"tool"`
	Path     string `json:"path"`
	EnvVar   string `json:"env_var,omitempty"`
	EnvSet   bool   `json:"env_set"`
	Detected bool   `json:"detected"`
	Sessions int    `json:"sessions"`
	Live     bool   `json:"live"`
}

func runDoctor(ctx context.Context, out interface{ Write(p []byte) (int, error) }, g *Globals) error {
	adapters := g.activeAdapters()
	reports := make([]doctorReport, 0, len(adapters))

	progress := !g.Quiet && !g.JSON

	for _, a := range adapters {
		report := doctorReport{
			Tool:     a.Name(),
			Path:     a.Root(),
			EnvVar:   a.EnvVar(),
			Detected: a.Detected(),
		}
		if a.EnvVar() != "" {
			_, report.EnvSet = os.LookupEnv(a.EnvVar())
		}
		if report.Detected {
			if progress {
				fmt.Fprintf(os.Stderr, "discovering %s ...\n", a.Name())
			}
			arts, err := a.Discover(ctx, adapter.Filter{})
			if err != nil {
				fmt.Fprintf(os.Stderr, "geheim: %s discover error: %v\n", a.Name(), err)
			}
			report.Sessions = len(arts)
			if live, err := a.IsLive(); err == nil {
				report.Live = live
			}
		}
		reports = append(reports, report)
	}

	if g.JSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(reports)
	}

	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TOOL\tDETECTED\tROOT\tENV\tSESSIONS\tLIVE")
	for _, r := range reports {
		mark := "no"
		if r.Detected {
			mark = "yes"
		}
		envCol := "-"
		if r.EnvVar != "" {
			if r.EnvSet {
				envCol = r.EnvVar + "=set"
			} else {
				envCol = r.EnvVar + "=unset"
			}
		}
		liveCol := "-"
		if r.Detected {
			if r.Live {
				liveCol = "live (will skip)"
			} else {
				liveCol = "idle"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n",
			r.Tool, mark, r.Path, envCol, r.Sessions, liveCol)
	}
	return tw.Flush()
}

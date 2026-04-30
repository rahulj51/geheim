package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/rahulj51/geheim/internal/adapter"
)

// adapterOptions translates Globals into adapter.Options.
func (g *Globals) adapterOptions() adapter.Options {
	return adapter.Options{
		ClaudeDir:   g.ClaudeDir,
		CodexDir:    g.CodexDir,
		OpenCodeDir: g.OpenCodeDir,
		PiDir:       g.PiDir,
	}
}

// activeAdapters returns adapters honoring --tool / --skip filters. Filter
// values are case-insensitive and matched against Adapter.Name().
func (g *Globals) activeAdapters() []adapter.Adapter {
	all := adapter.All(g.adapterOptions())
	include := normalize(g.Tools)
	skip := normalize(g.SkipTools)

	out := make([]adapter.Adapter, 0, len(all))
	for _, a := range all {
		name := strings.ToLower(a.Name())
		if len(include) > 0 && !contains(include, name) {
			continue
		}
		if contains(skip, name) {
			continue
		}
		out = append(out, a)
	}
	return out
}

func (g *Globals) olderThanDuration() (time.Duration, error) {
	return parseDuration(g.OlderThan)
}

// parseDuration accepts standard Go durations plus a "d" suffix for days.
// Empty input returns zero duration (no filter).
func parseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil {
			return 0, fmt.Errorf("invalid days value %q: %w", s, err)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

func normalize(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		out = append(out, s)
	}
	return out
}

func contains(haystack []string, needle string) bool {
	for _, h := range haystack {
		if h == needle {
			return true
		}
	}
	return false
}

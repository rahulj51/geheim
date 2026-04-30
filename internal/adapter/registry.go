package adapter

// Options configures adapter construction. Empty fields fall back to
// env vars and defaults.
type Options struct {
	ClaudeDir   string
	CodexDir    string
	OpenCodeDir string
	PiDir       string
}

// All constructs every supported adapter using the provided options.
// Adapters are returned even when not detected; callers filter via
// Adapter.Detected().
func All(opts Options) []Adapter {
	return []Adapter{
		NewClaude(opts.ClaudeDir),
		NewCodex(opts.CodexDir),
		NewOpenCode(opts.OpenCodeDir),
		NewPi(opts.PiDir),
	}
}

// Detected returns only adapters whose storage exists on disk.
func Detected(opts Options) []Adapter {
	all := All(opts)
	out := make([]Adapter, 0, len(all))
	for _, a := range all {
		if a.Detected() {
			out = append(out, a)
		}
	}
	return out
}

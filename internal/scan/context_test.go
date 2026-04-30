package scan

import "testing"

func TestIsRecordSuspicious(t *testing.T) {
	cases := []struct {
		name string
		line string
		want bool
	}{
		{
			"write to test file",
			`{"type":"tool_use","input":{"file_path":"/x/y/foo_test.go","content":"AKIA..."}}`,
			true,
		},
		{
			"write to non-test file",
			`{"type":"tool_use","input":{"file_path":"/x/y/handler.go","content":"AKIA..."}}`,
			false,
		},
		{
			"docs path",
			`{"input":{"file_path":"docs/secrets-howto.md"}}`,
			true,
		},
		{
			"local-research path",
			`{"input":{"file_path":"local-research/spec.md"}}`,
			true,
		},
		{
			"node_modules read",
			`{"input":{"file_path":"node_modules/foo/index.js"}}`,
			true,
		},
		{
			"vendor read",
			`{"input":{"file_path":"vendor/github.com/x/y/sample.go"}}`,
			true,
		},
		{
			"command cat test fixture",
			`{"input":{"command":"cat /repo/internal/scan/rules_test.go"}}`,
			true,
		},
		{
			"command real env dump",
			`{"input":{"command":"cat .env"}}`,
			false,
		},
		{
			"plain text non-json line",
			`some plain text without JSON`,
			false,
		},
		{
			"json with no context keys",
			`{"role":"user","content":"hello"}`,
			false,
		},
		{
			"nested message content (claude shape)",
			`{"message":{"content":[{"type":"tool_use","name":"Write","input":{"file_path":"src/spec.go","content":"x"}}]}}`,
			false,
		},
		{
			"nested message content with test path",
			`{"message":{"content":[{"type":"tool_use","name":"Write","input":{"file_path":"src/foo_test.go","content":"x"}}]}}`,
			true,
		},
		{
			"empty",
			``,
			false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := IsRecordSuspicious([]byte(tc.line))
			if got != tc.want {
				t.Errorf("IsRecordSuspicious(%q) = %v, want %v", tc.line, got, tc.want)
			}
		})
	}
}

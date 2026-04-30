package scan

import "testing"

func TestShannonEntropy(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		minBits float64
		maxBits float64
	}{
		{"all same byte", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 0, 0},
		{"two distinct bytes equally", "ABABABABABABABABAB", 0.99, 1.01},
		{"alphanumeric varied", "Kp9zR3xT7vN2bL5mQ8wY1jH6cF4dG0eE", 4.5, 5.1},
		{"empty", "", 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := shannonEntropy([]byte(tc.input))
			if got < tc.minBits || got > tc.maxBits {
				t.Errorf("entropy(%q) = %.3f, want in [%.2f, %.2f]",
					tc.input, got, tc.minBits, tc.maxBits)
			}
		})
	}
}

func TestLooksRandomEnough(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{"short string exempt", "AAAA", true},
		{"all-A long padding", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", false},
		{"all zero long padding", "00000000000000000000000000000000", false},
		{"random alphanumeric", "Kp9zR3xT7vN2bL5mQ8wY1jH6cF4dG0eE", true},
		{"two chars equal split", "ABABABABABABABABABABABABABABABABAB", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := looksRandomEnough([]byte(tc.input))
			if got != tc.want {
				t.Errorf("looksRandomEnough(%q) = %v, want %v",
					tc.input, got, tc.want)
			}
		})
	}
}

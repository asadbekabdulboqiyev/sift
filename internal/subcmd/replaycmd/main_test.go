package replaycmd

import (
	"strings"
	"testing"
)

func TestParseRate(t *testing.T) {
	cases := []struct {
		input string
		want  float64
		ok    bool
	}{
		{"1x", 1.0, true},
		{"5x", 5.0, true},
		{"10x", 10.0, true},
		{"100x", 100.0, true},
		{"0.5x", 0.5, true},
		{"invalid", 0, false},
		{"", 0, false},
		{"abc", 0, false},
	}
	for _, c := range cases {
		got, err := parseRate(c.input)
		if c.ok {
			if err != nil {
				t.Errorf("parseRate(%q) unexpected error: %v", c.input, err)
				continue
			}
			if got != c.want {
				t.Errorf("parseRate(%q) = %v, want %v", c.input, got, c.want)
			}
		} else {
			if err == nil {
				t.Errorf("parseRate(%q) expected error, got %v", c.input, got)
			}
		}
	}
}

// TestParseRateRejectsNonFiniteValues pins F-04: strconv.ParseFloat accepts
// "NaN" and "Inf" strings. Passing either to the replay engine turns the
// pacing multiplier into a non-finite time.Duration, whose conversion is
// platform-dependent. Both must be rejected at the CLI boundary.
func TestParseRateRejectsNonFiniteValues(t *testing.T) {
	for _, input := range []string{"NaN", "nan", "+Inf", "Inf", "-Inf"} {
		t.Run(input, func(t *testing.T) {
			// Arrange: a textual rate that ParseFloat accepts but the engine cannot use.
			// Act
			got, err := parseRate(input)
			// Assert
			if err == nil {
				t.Fatalf("parseRate(%q) = %v, err=nil; want a finite-positive rate error", input, got)
			}
			if !strings.Contains(err.Error(), "finite") {
				t.Errorf("parseRate(%q) error = %q; want an explicit finite error", input, err.Error())
			}
		})
	}
}

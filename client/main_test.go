package main

import (
	"strings"
	"testing"
)

func TestParseChambersRejectsEnvSuffixCollisions(t *testing.T) {
	// Both names are valid chambers with different derived secrets, but one
	// process can only read one OPENSESAME_SECRET_MY_ISP.
	if _, err := parseChambers("my-isp,my_isp"); err == nil {
		t.Fatal("expected chambers sharing an environment variable to be rejected")
	}
	if _, err := parseChambers("vq,VQ"); err == nil {
		t.Fatal("expected case-folded chamber names to be rejected")
	}
	if got, err := parseChambers("vq,mr"); err != nil || len(got) != 2 {
		t.Fatalf("distinct chambers should parse: %v %v", got, err)
	}
}

// --name and --node are held to the Workers server's limit, which counts
// UTF-16 units after trimming.
func TestValidLabelMatchesTheServersLimit(t *testing.T) {
	for _, tc := range []struct {
		s    string
		want bool
	}{
		{"", true},
		{strings.Repeat("a", 96), true},
		{"  " + strings.Repeat("a", 96) + "  ", true},
		{strings.Repeat("a", 97), false},
		{strings.Repeat("é", 96), true},
		{strings.Repeat("😀", 48), true},
		{strings.Repeat("😀", 49), false},
	} {
		if got := validLabel(tc.s); got != tc.want {
			t.Errorf("validLabel(%d runes) = %v, want %v", len([]rune(tc.s)), got, tc.want)
		}
	}
}

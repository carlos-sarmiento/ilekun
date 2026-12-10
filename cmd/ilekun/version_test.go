package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The VERSION file holds the calendar version vYYYY.MM.DD without the "v",
// with a ".N" suffix (N >= 1) for later releases on the same day.
var versionPattern = regexp.MustCompile(`^(\d{4})\.(\d{2})\.(\d{2})(\.[1-9][0-9]*)?$`)

func TestVersionFileFormat(t *testing.T) {
	raw, err := os.ReadFile("../../VERSION")
	if err != nil {
		t.Fatal(err)
	}
	v := strings.TrimSpace(string(raw))
	m := versionPattern.FindStringSubmatch(v)
	if m == nil {
		t.Fatalf("VERSION %q is not YYYY.MM.DD[.N]", v)
	}
	if _, err := time.Parse("2006.01.02", m[1]+"."+m[2]+"."+m[3]); err != nil {
		t.Fatalf("VERSION %q is not a real date: %v", v, err)
	}
	if string(raw) != v+"\n" {
		t.Fatalf("VERSION must be one line ending in a newline, got %q", raw)
	}
}

package main

import "testing"

func TestFactsAreReportedOnLinuxUnlessTurnedOff(t *testing.T) {
	for _, c := range []struct {
		goos, value string
		want        bool
	}{{"linux", "", true}, {"linux", "0", false}, {"darwin", "", false}, {"darwin", "1", true}} {
		t.Setenv("LATTICE_REPORT_FACTS", c.value)
		if got := reportFactsDefault(c.goos); got != c.want {
			t.Errorf("%s with %q: got %v, want %v", c.goos, c.value, got, c.want)
		}
	}
}

package notmain

import (
	"testing"
	"time"
)

func TestLandmarkPeriod(t *testing.T) {
	testCases := []struct {
		name        string
		maxValidity time.Duration
		expect      time.Duration
	}{
		{"Validity of 6 days", 160 * time.Hour, time.Hour},
		{"Validity of 7 days", 7 * 24 * time.Hour, time.Hour},
		{"Validity just over 7 days", 7*24*time.Hour + time.Second, 4 * time.Hour},
		{"Validity of 47 days", 47 * 24 * time.Hour, 4 * time.Hour},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := landmarkPeriod(tc.maxValidity)
			if got != tc.expect {
				t.Errorf("landmarkPeriod(%s) = %s, want %s", tc.maxValidity, got, tc.expect)
			}
		})
	}
}

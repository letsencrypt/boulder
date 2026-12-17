package notmain

import (
	"strings"
	"testing"
	"time"
)

// TestCheckLandmarkPeriod checks the shortest landmarkPeriod allowed for
// certificate validity up to 7 days, and for validity exceeding it.
func TestCheckLandmarkPeriod(t *testing.T) {
	testCases := []struct {
		name              string
		landmarkPeriod    time.Duration
		maxValidity       time.Duration
		expectErrContains string
	}{
		{"Validity of 6 days, hourly", time.Hour, 160 * time.Hour, ""},
		{"Validity of 7 days, hourly", time.Hour, 7 * 24 * time.Hour, ""},
		{"Validity of 7 days, under an hour", 59 * time.Minute, 7 * 24 * time.Hour, "shorter than 1h0m0s"},
		{"Validity just over 7 days, hourly", time.Hour, 7*24*time.Hour + time.Second, "shorter than 4h0m0s"},
		{"Validity of 47 days, every 4 hours", 4 * time.Hour, 47 * 24 * time.Hour, ""},
		{"Validity of 47 days, under 4 hours", 3*time.Hour + 59*time.Minute, 47 * 24 * time.Hour, "shorter than 4h0m0s"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkLandmarkPeriod(tc.landmarkPeriod, tc.maxValidity)
			if tc.expectErrContains == "" {
				if err != nil {
					t.Errorf("checkLandmarkPeriod(%s, %s) = %s, want success", tc.landmarkPeriod, tc.maxValidity, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.expectErrContains) {
				t.Errorf("checkLandmarkPeriod(%s, %s) = %s, want error containing %q", tc.landmarkPeriod, tc.maxValidity, err, tc.expectErrContains)
			}
		})
	}
}

package landmark

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// publishTime is the time the mtc-tlog examples were published at.
var publishTime = time.Unix(1700000000, 0)

// TestUnmarshalRoundTrip parses landmarks files and checks that they marshal
// back to the same bytes.
func TestUnmarshalRoundTrip(t *testing.T) {
	testCases := []struct {
		name   string
		doc    string
		expect []Landmark
	}{
		{
			name: "Three active and one expired",
			doc:  "42\n1234567 1700009800\n1230000 1700006200\n1225000 1700002600\n1220000 1699999000\n",
			expect: []Landmark{
				{Number: 42, TreeSize: 1234567, Expiry: time.Unix(1700009800, 0)},
				{Number: 41, TreeSize: 1230000, Expiry: time.Unix(1700006200, 0)},
				{Number: 40, TreeSize: 1225000, Expiry: time.Unix(1700002600, 0)},
				{Number: 39, TreeSize: 1220000, Expiry: time.Unix(1699999000, 0)},
			},
		},
		{
			name: "All active down to landmark zero",
			doc:  "3\n1234567 1700009800\n1230000 1700006200\n1225000 1700002600\n0 0\n",
			expect: []Landmark{
				{Number: 3, TreeSize: 1234567, Expiry: time.Unix(1700009800, 0)},
				{Number: 2, TreeSize: 1230000, Expiry: time.Unix(1700006200, 0)},
				{Number: 1, TreeSize: 1225000, Expiry: time.Unix(1700002600, 0)},
				{Number: 0, TreeSize: 0, Expiry: time.Unix(0, 0)},
			},
		},
		{
			name:   "No landmarks allocated",
			doc:    "0\n0 0\n",
			expect: []Landmark{{Number: 0, TreeSize: 0, Expiry: time.Unix(0, 0)}},
		},
		{
			name: "Largest values",
			doc:  "281474976710655\n281474976710655 1700009800\n281474976710654 1699999000\n",
			expect: []Landmark{
				{Number: 1<<48 - 1, TreeSize: 1<<48 - 1, Expiry: time.Unix(1700009800, 0)},
				{Number: 1<<48 - 2, TreeSize: 1<<48 - 2, Expiry: time.Unix(1699999000, 0)},
			},
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			s, err := Unmarshal([]byte(tc.doc), publishTime)
			if err != nil {
				t.Fatalf("Unmarshal(%q) = %s, want success", tc.doc, err)
			}
			if !slices.Equal(s.landmarks, tc.expect) {
				t.Errorf("Unmarshal(%q) = %+v, want %+v", tc.doc, s.landmarks, tc.expect)
			}
			if s.Latest() != tc.expect[0] {
				t.Errorf("Latest() = %+v, want %+v", s.Latest(), tc.expect[0])
			}
			got, err := s.Marshal(publishTime)
			if err != nil {
				t.Fatalf("Marshal: %s", err)
			}
			if string(got) != tc.doc {
				t.Errorf("Marshal = %q, want %q", got, tc.doc)
			}
		})
	}
}

func TestUnmarshalRejects(t *testing.T) {
	testCases := []struct {
		name              string
		doc               string
		expectErrContains string
	}{
		{"Empty", "", "does not end with a newline"},
		{"Only a newline", "\n", "parsing latest landmark number"},
		{"No final newline", "1\n5 1700009800\n0 0", "does not end with a newline"},
		{"Header only", "1\n", "no landmarks"},
		{"Header has leading zero", "01\n5 1700009800\n0 0\n", "leading zero"},
		{"Header has sign", "+1\n5 1700009800\n0 0\n", "parsing latest landmark number"},
		{"Header has trailing space", "1 \n5 1700009800\n0 0\n", "parsing latest landmark number"},
		{"Header too large", "281474976710656\n5 1700009800\n4 1699999000\n", "greater than the maximum"},
		{"More landmarks than the header allows", "1\n5 1700009800\n4 1699999000\n0 0\n", "has 3 landmarks"},
		{"Blank line", "2\n5 1700009800\n\n0 0\n", "has no space"},
		{"Extra final newline", "1\n5 1700009800\n0 0\n\n", "has 3 landmarks"},
		{"Carriage return", "1\n5 1700009800\r\n0 0\n", "parsing expiry"},
		{"No expiry", "1\n5\n0 0\n", "has no space"},
		{"Two spaces", "1\n5  1700009800\n0 0\n", "parsing expiry"},
		{"Tab", "1\n5\t1700009800\n0 0\n", "has no space"},
		{"Leading space", "1\n 5 1700009800\n0 0\n", "parsing tree size"},
		{"Trailing space", "1\n5 1700009800 \n0 0\n", "parsing expiry"},
		{"Third field", "1\n5 1700009800 7\n0 0\n", "parsing expiry"},
		{"Negative tree size", "1\n-5 1700009800\n0 0\n", "parsing tree size"},
		{"Negative expiry", "1\n5 -1\n0 0\n", "parsing expiry"},
		{"Tree size has leading zero", "1\n05 1700009800\n0 0\n", "leading zero"},
		{"Expiry has leading zero", "1\n5 01700009800\n0 0\n", "leading zero"},
		{"Hexadecimal", "1\n0x5 1700009800\n0 0\n", "parsing tree size"},
		{"Tree size too large", "2\n281474976710656 1700009800\n5 1699999000\n", "greater than the maximum"},
		{"Expiry overflows", "1\n5 9223372036854775808\n0 0\n", "parsing expiry"},
		{"Tree sizes equal", "9\n50 1700009800\n50 1699999000\n", "is not less than"},
		{"Tree sizes increasing", "9\n50 1700009800\n60 1699999000\n", "is not less than"},
		{"Expiries increasing", "9\n60 1699999000\n50 1700009800\n", "is after"},
		{"Tree size less than landmark number", "9\n8 1699999000\n", "too small"},
		{"Landmark zero has a tree size", "1\n5 1700009800\n1 0\n", "landmark 0"},
		{"Landmark zero has an expiry", "1\n5 1700009800\n0 1\n", "landmark 0"},
		{"None expired", "9\n20 1700009800\n10 1700006200\n", "no landmark has expired"},
		{"Oldest expires this second", "9\n20 1700009800\n10 1700000000\n", "no landmark has expired"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Unmarshal([]byte(tc.doc), publishTime)
			if err == nil {
				t.Fatalf("Unmarshal(%q) succeeded, want error containing %q", tc.doc, tc.expectErrContains)
			}
			if !strings.Contains(err.Error(), tc.expectErrContains) {
				t.Errorf("Unmarshal(%q) = %q, want error containing %q", tc.doc, err, tc.expectErrContains)
			}
		})
	}
}

// TestAppend checks that Append adds each new landmark above the ones before
// it.
func TestAppend(t *testing.T) {
	s := NewSequence()
	err := s.Append(100, time.Unix(1700010800, 0))
	if err != nil {
		t.Fatalf("appending the first landmark: %s", err)
	}
	err = s.Append(200, time.Unix(1700014400, 0))
	if err != nil {
		t.Fatalf("appending the second landmark: %s", err)
	}
	err = s.Append(300, time.Unix(1700014400, 0))
	if err != nil {
		t.Fatalf("appending a landmark with the latest landmark's expiry: %s", err)
	}

	got, err := s.Marshal(publishTime)
	if err != nil {
		t.Fatalf("Marshal: %s", err)
	}
	expect := "3\n300 1700014400\n200 1700014400\n100 1700010800\n0 0\n"
	if string(got) != expect {
		t.Errorf("Marshal = %q, want %q", got, expect)
	}
}

func TestAppendRejects(t *testing.T) {
	s, err := Unmarshal([]byte("42\n1234567 1700009800\n1220000 1699999000\n"), publishTime)
	if err != nil {
		t.Fatalf("Unmarshal: %s", err)
	}
	before := slices.Clone(s.landmarks)

	testCases := []struct {
		name              string
		treeSize          int64
		expiry            time.Time
		expectErrContains string
	}{
		{"Same tree size", 1234567, time.Unix(1700009800, 0), "is not greater than"},
		{"Smaller tree size", 1234566, time.Unix(1700009800, 0), "is not greater than"},
		{"Tree size too large", 1 << 48, time.Unix(1700009800, 0), "greater than the maximum"},
		{"Earlier expiry", 1234568, time.Unix(1700009799, 0), "is before"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			err := s.Append(tc.treeSize, tc.expiry)
			if err == nil {
				t.Fatalf("Append(%d, %d) succeeded, want error containing %q", tc.treeSize, tc.expiry.Unix(), tc.expectErrContains)
			}
			if !strings.Contains(err.Error(), tc.expectErrContains) {
				t.Errorf("Append(%d, %d) = %q, want error containing %q", tc.treeSize, tc.expiry.Unix(), err, tc.expectErrContains)
			}
			if !slices.Equal(s.landmarks, before) {
				t.Errorf("failed Append changed the sequence to %+v", s.landmarks)
			}
		})
	}

	last, err := Unmarshal([]byte("281474976710655\n281474976710655 1700009800\n281474976710654 1699999000\n"), publishTime)
	if err != nil {
		t.Fatalf("Unmarshal: %s", err)
	}
	err = last.Append(1<<48-1, time.Unix(1700009800, 0))
	if err == nil || !strings.Contains(err.Error(), "largest possible") {
		t.Errorf("Append after the largest landmark number = %s, want error containing %q", err, "largest possible")
	}
}

// TestMarshal checks that Marshal writes every active landmark and the newest
// expired one, and returns an error when no landmark has expired.
func TestMarshal(t *testing.T) {
	s, err := Unmarshal([]byte("4\n400 1700021600\n300 1700018000\n200 1700014400\n100 1700010800\n0 0\n"), publishTime)
	if err != nil {
		t.Fatalf("Unmarshal: %s", err)
	}

	testCases := []struct {
		name   string
		now    time.Time
		expect string
	}{
		{"All active", time.Unix(1700000000, 0), "4\n400 1700021600\n300 1700018000\n200 1700014400\n100 1700010800\n0 0\n"},
		{"During the second a landmark expires in", time.Unix(1700010800, 0), "4\n400 1700021600\n300 1700018000\n200 1700014400\n100 1700010800\n0 0\n"},
		{"One expired", time.Unix(1700010801, 0), "4\n400 1700021600\n300 1700018000\n200 1700014400\n100 1700010800\n"},
		{"All expired", time.Unix(1700021601, 0), "4\n400 1700021600\n"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.Marshal(tc.now)
			if err != nil {
				t.Fatalf("Marshal(%d): %s", tc.now.Unix(), err)
			}
			if string(got) != tc.expect {
				t.Errorf("Marshal(%d) = %q, want %q", tc.now.Unix(), got, tc.expect)
			}
		})
	}

	// Without landmark zero, nothing in the sequence has expired during the
	// second its oldest landmark expires in.
	s, err = Unmarshal([]byte("4\n400 1700021600\n300 1700018000\n"), time.Unix(1700018001, 0))
	if err != nil {
		t.Fatalf("Unmarshal: %s", err)
	}
	_, err = s.Marshal(time.Unix(1700018000, 0))
	if err == nil || !strings.Contains(err.Error(), "no landmark has expired") {
		t.Errorf("Marshal with no expired landmark = %s, want error containing %q", err, "no landmark has expired")
	}
}

// Package landmark implements an issuance log's landmark sequence and the
// landmarks file that publishes its active landmarks.
//
//   - https://ietf-plants-wg.github.io/merkle-tree-certs/draft-ietf-plants-merkle-tree-certs.html#name-landmark-tree-sizes
//   - https://c2sp.org/mtc-tlog@v0.2.0#landmarks
package landmark

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/letsencrypt/boulder/trees"
	"github.com/letsencrypt/boulder/trees/subtree"
)

// maxNumber is the largest landmark number a landmarks file can carry per
// mtc-tlog.
const maxNumber = 1<<48 - 1

// CheckPeriod is how often an MTCA checks whether a new landmark is due.
// Checking much more often than it allocates means a landmark that came due
// while the MTCA was down is allocated soon after it starts.
const CheckPeriod = time.Minute

// Period returns the minimum time between landmarks for a log whose longest
// certificate validity is maxValidity. The CQRP, Section 2.6.2, sets both an
// interval and a limit for each case, and allocating no more often than the
// interval keeps the log within the limit.
func Period(maxValidity time.Duration) time.Duration {
	if maxValidity <= 7*24*time.Hour {
		// "Up to 7-day validity: SHOULD generate landmarks approximately every
		// hour, and MUST NOT exceed a total of 220 landmarks over any 7-day
		// period."
		return time.Hour
	}
	// "Exceeding 7-day validity (up to 47 days): SHOULD generate landmarks
	// approximately every 4 hours, and MUST NOT exceed a total of 370 landmarks
	// over any 47-day period."
	return 4 * time.Hour
}

// ErrNotAllocated is returned when no landmark includes a log entry yet.
var ErrNotAllocated = errors.New("no landmark includes the entry yet")

// ErrExpired is returned when the landmark that includes a log entry is too
// old for the sequence to hold its landmark subtrees.
var ErrExpired = errors.New("the landmark which includes the entry has expired")

// Landmark is one entry in a landmark sequence.
type Landmark struct {
	// Number identifies the landmark. Landmarks are numbered consecutively
	// from zero.
	Number int64
	// TreeSize is the size of the tree when the landmark was allocated.
	TreeSize int64
	// Expiry is the landmark's expiration time, to the second.
	Expiry time.Time
}

// expired returns true if the landmark's expiration time is before now. The
// landmarks file counts in whole seconds, so a landmark is not expired
// during the second it expires in.
func (l Landmark) expired(now time.Time) bool {
	return l.Expiry.Unix() < now.Unix()
}

// Sequence is the newest end of an issuance log's landmark sequence.
type Sequence struct {
	// landmarks is ordered newest first, as in the landmarks file, and is
	// never empty.
	landmarks []Landmark
}

// NewSequence returns the landmark sequence of a log that has not allocated any
// landmarks. It contains only landmark zero, which has a tree size of zero and
// expired at the Epoch.
func NewSequence() *Sequence {
	return &Sequence{landmarks: []Landmark{{Expiry: time.Unix(0, 0)}}}
}

// Latest returns the most recently allocated landmark.
func (s *Sequence) Latest() Landmark {
	return s.landmarks[0]
}

// SubtreeFor returns the landmark and landmark-relative subtree which cover
// the given index. It returns ErrNotAllocated if there is no covering landmar
// yet, or ErrExpired if it has fallen off the bottom of the sequence.
func (s *Sequence) SubtreeFor(index int64) (Landmark, subtree.Subtree, error) {
	if index < 0 {
		return Landmark{}, subtree.Subtree{}, fmt.Errorf("entry index %d is negative", index)
	}
	if index >= s.Latest().TreeSize {
		return Landmark{}, subtree.Subtree{}, ErrNotAllocated
	}

	// Tree sizes decrease along the slice, so the landmark we want is the last
	// one whose tree size is greater than index.
	older := slices.IndexFunc(s.landmarks, func(l Landmark) bool {
		return l.TreeSize <= index
	})
	if older == -1 {
		return Landmark{}, subtree.Subtree{}, ErrExpired
	}
	l := s.landmarks[older-1]

	covering, err := subtree.FindCoveringSubtrees(s.landmarks[older].TreeSize, l.TreeSize)
	if err != nil {
		return Landmark{}, subtree.Subtree{}, fmt.Errorf("finding the subtrees of landmark %d: %w", l.Number, err)
	}
	for _, st := range covering {
		if st.Start <= index && index < st.End {
			return l, st, nil
		}
	}
	// This should never happen. The two subtrees cover every entry between the
	// two landmarks' tree sizes.
	return Landmark{}, subtree.Subtree{}, fmt.Errorf("neither subtree of landmark %d contains entry %d", l.Number, index)
}

// Append adds a new landmark of the given tree size and expiry to the sequence.
// It returns an error, and leaves the sequence unchanged, if the new landmark's
// tree size is not greater than the latest landmark's, if its expiry is before
// the latest landmark's, or if its number or tree size would be too large.
func (s *Sequence) Append(treeSize int64, expiry time.Time) error {
	latest := s.Latest()
	if latest.Number >= maxNumber {
		return fmt.Errorf("landmark number %d is the largest possible", latest.Number)
	}
	if treeSize <= latest.TreeSize {
		return fmt.Errorf("tree size %d is not greater than landmark %d's tree size %d",
			treeSize, latest.Number, latest.TreeSize)
	}
	if treeSize > trees.MaxSize {
		return fmt.Errorf("tree size %d is greater than the maximum of %d", treeSize, int64(trees.MaxSize))
	}
	if expiry.Unix() < latest.Expiry.Unix() {
		return fmt.Errorf("expiry %d is before landmark %d's expiry %d",
			expiry.Unix(), latest.Number, latest.Expiry.Unix())
	}

	s.landmarks = append(
		[]Landmark{{Number: latest.Number + 1, TreeSize: treeSize, Expiry: time.Unix(expiry.Unix(), 0)}},
		s.landmarks...,
	)
	return nil
}

// Marshal returns the sequence as a landmarks file published at now. It leaves
// out all landmarks that have expired by now, other than the newest of them,
// which marks the end of the active landmarks. It returns an error if no
// landmark in the sequence has expired by now.
func (s *Sequence) Marshal(now time.Time) ([]byte, error) {
	newestExpiredIndex := slices.IndexFunc(s.landmarks, func(l Landmark) bool {
		return l.expired(now)
	})
	// As specified by mtc-tlog, "Tree sizes MUST be strictly monotonically
	// decreasing, and expiration times MUST be monotonically decreasing. There
	// MUST be at least one expiration time before the current time".
	//
	// https://c2sp.org/mtc-tlog@v0.2.0#landmarks
	if newestExpiredIndex == -1 {
		return nil, errors.New("no landmark has expired")
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%d\n", s.Latest().Number)
	for _, l := range s.landmarks[:newestExpiredIndex+1] {
		fmt.Fprintf(&buf, "%d %d\n", l.TreeSize, l.Expiry.Unix())
	}
	return buf.Bytes(), nil
}

// parseCanonicalDecimal parses a non-negative decimal integer that has no
// extra leading zeros.
func parseCanonicalDecimal(s string) (int64, error) {
	if len(s) > 1 && s[0] == '0' {
		return 0, errors.New("leading zero")
	}
	// A bit size of 63 keeps the result within an int64.
	n, err := strconv.ParseUint(s, 10, 63)
	if err != nil {
		return 0, err
	}
	return int64(n), nil
}

// Unmarshal parses a landmarks file read at now. It returns an error if the
// file does not strictly follow the format, or if none of its landmarks has
// expired by now.
//
// https://c2sp.org/mtc-tlog@v0.2.0#landmarks
func Unmarshal(doc []byte, now time.Time) (*Sequence, error) {
	text, ok := strings.CutSuffix(string(doc), "\n")
	if !ok {
		return nil, errors.New("landmarks file does not end with a newline")
	}
	lines := strings.Split(text, "\n")

	latest, err := parseCanonicalDecimal(lines[0])
	if err != nil {
		return nil, fmt.Errorf("parsing latest landmark number %q: %w", lines[0], err)
	}
	if latest > maxNumber {
		return nil, fmt.Errorf("latest landmark number %d is greater than the maximum of %d", latest, int64(maxNumber))
	}

	lines = lines[1:]
	if len(lines) == 0 {
		return nil, errors.New("landmarks file has no landmarks")
	}
	if int64(len(lines)) > latest+1 {
		return nil, fmt.Errorf("landmarks file has %d landmarks, but latest landmark number is %d", len(lines), latest)
	}

	var landmarks []Landmark
	for i, line := range lines {
		number := latest - int64(i)

		sizeField, expiryField, ok := strings.Cut(line, " ")
		if !ok {
			return nil, fmt.Errorf("landmark %d: line %q has no space", number, line)
		}
		treeSize, err := parseCanonicalDecimal(sizeField)
		if err != nil {
			return nil, fmt.Errorf("landmark %d: parsing tree size %q: %w", number, sizeField, err)
		}
		if treeSize > trees.MaxSize {
			return nil, fmt.Errorf("landmark %d: tree size %d is greater than the maximum of %d", number, treeSize, int64(trees.MaxSize))
		}
		expiry, err := parseCanonicalDecimal(expiryField)
		if err != nil {
			return nil, fmt.Errorf("landmark %d: parsing expiry %q: %w", number, expiryField, err)
		}

		// Tree sizes strictly increase from landmark zero's tree size of
		// zero, so no landmark's tree size can be less than its number.
		if treeSize < number {
			return nil, fmt.Errorf("landmark %d: tree size %d is too small", number, treeSize)
		}
		if number == 0 && (treeSize != 0 || expiry != 0) {
			return nil, fmt.Errorf("landmark 0: line %q is not %q", line, "0 0")
		}
		if i > 0 {
			newer := landmarks[i-1]
			if treeSize >= newer.TreeSize {
				return nil, fmt.Errorf("landmark %d: tree size %d is not less than landmark %d's tree size %d",
					number, treeSize, newer.Number, newer.TreeSize)
			}
			if expiry > newer.Expiry.Unix() {
				return nil, fmt.Errorf("landmark %d: expiry %d is after landmark %d's expiry %d",
					number, expiry, newer.Number, newer.Expiry.Unix())
			}
		}

		landmarks = append(landmarks, Landmark{Number: number, TreeSize: treeSize, Expiry: time.Unix(expiry, 0)})
	}

	// As specified by mtc-tlog, "Decoders MUST reject documents that do not
	// strictly conform to the above requirements, including extraneous
	// whitespace and the lack of an expired landmark."
	if !slices.ContainsFunc(landmarks, func(l Landmark) bool { return l.expired(now) }) {
		return nil, errors.New("no landmark has expired")
	}

	return &Sequence{landmarks: landmarks}, nil
}

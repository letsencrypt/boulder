package loglist

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"time"
)

// purpose is the use to which a log list will be put. This type exists to allow
// the following consts to be declared for use by LogList consumers.
type purpose string

// Issuance means that the new log list should only contain Usable logs, which
// can issue SCTs that will be trusted by all Chrome clients.
const Issuance purpose = "scts"

// Informational means that the new log list can contain Usable, Qualified, and
// Pending logs, which will all accept submissions but not necessarily be
// trusted by Chrome clients.
const Informational purpose = "info"

// Validation means that the new log list should only contain Usable and
// Readonly logs, whose SCTs will be trusted by all Chrome clients but aren't
// necessarily still issuing SCTs today.
const Validation purpose = "lint"

// List represents a list of logs arranged by the "v3" schema as published by
// Chrome: https://www.gstatic.com/ct/log_list/v3/log_list_schema.json
type List []Log

// Log represents a single log run by an operator. It contains just the info
// necessary to determine whether we want to submit to that log, and how to
// do so.
type Log struct {
	Operator       string
	Name           string
	Id             string
	Key            []byte
	Url            string
	StartInclusive time.Time
	EndExclusive   time.Time
	State          state
	Type           string
}

// state is the state of a log, from the perspective of the publisher of the
// log list. The values are the names used for each state in the log list
// schema.
type state string

const (
	// stateUndefined is the state of a log which has no "state" field, or whose
	// "state" field doesn't contain any of the states we know about.
	stateUndefined state = ""
	statePending   state = "pending"
	stateQualified state = "qualified"
	stateUsable    state = "usable"
	stateReadOnly  state = "readonly"
	stateRetired   state = "retired"
	stateRejected  state = "rejected"
)

// usableForPurpose returns true if the log state is acceptable for the given
// log list purpose, and false otherwise.
func usableForPurpose(s state, p purpose) bool {
	switch p {
	case Issuance:
		return s == stateUsable
	case Informational:
		return s == stateUsable || s == stateQualified || s == statePending
	case Validation:
		return s == stateUsable || s == stateReadOnly
	}
	return false
}

// The following types mirror just as much of the "v3" log list schema as we
// need. All other fields are ignored.

type jsonLogList struct {
	Operators []jsonOperator `json:"operators"`
}

type jsonOperator struct {
	Name string `json:"name"`
	// Logs are logs which implement the RFC 6962 API.
	Logs []jsonLog `json:"logs"`
	// TiledLogs are logs which implement the Static CT API.
	TiledLogs []jsonLog `json:"tiled_logs"`
}

// jsonLog is a single entry in either the "logs" or the "tiled_logs" list. The
// two kinds of entry differ only in how they give the log's address: RFC 6962
// logs have a "url", while Static CT API logs have a "submission_url" (and a
// "monitoring_url", which we don't need).
type jsonLog struct {
	Description      string     `json:"description"`
	LogID            []byte     `json:"log_id"`
	Key              []byte     `json:"key"`
	URL              string     `json:"url"`
	SubmissionURL    string     `json:"submission_url"`
	State            *jsonState `json:"state"`
	TemporalInterval *struct {
		StartInclusive time.Time `json:"start_inclusive"`
		EndExclusive   time.Time `json:"end_exclusive"`
	} `json:"temporal_interval"`
	Type string `json:"log_type"`
}

// jsonState is the "state" field of a log. The schema represents the state as
// an object with a single key naming the state, whose value holds details we
// don't need.
type jsonState struct {
	Pending   *struct{} `json:"pending"`
	Qualified *struct{} `json:"qualified"`
	Usable    *struct{} `json:"usable"`
	ReadOnly  *struct{} `json:"readonly"`
	Retired   *struct{} `json:"retired"`
	Rejected  *struct{} `json:"rejected"`
}

// state returns the single state named by the "state" field. Only one should
// be present; if somehow there are several, the first in the order below wins.
func (js *jsonState) state() state {
	switch {
	case js == nil:
		return stateUndefined
	case js.Pending != nil:
		return statePending
	case js.Qualified != nil:
		return stateQualified
	case js.Usable != nil:
		return stateUsable
	case js.ReadOnly != nil:
		return stateReadOnly
	case js.Retired != nil:
		return stateRetired
	case js.Rejected != nil:
		return stateRejected
	}
	return stateUndefined
}

// toLog converts a parsed log list entry into a Log, using the given URL as
// the address to which submissions should be sent.
func (jl jsonLog) toLog(operator string, url string) Log {
	log := Log{
		Operator: operator,
		Name:     jl.Description,
		Id:       base64.StdEncoding.EncodeToString(jl.LogID),
		Key:      jl.Key,
		Url:      url,
		State:    jl.State.state(),
		Type:     jl.Type,
	}
	if jl.TemporalInterval != nil {
		log.StartInclusive = jl.TemporalInterval.StartInclusive
		log.EndExclusive = jl.TemporalInterval.EndExclusive
	}
	return log
}

// isTestLog returns true if the log type is test is "test" or "monitoring_only".
// The schema documents a third option, "prod", which does not currently appear in Google's lists.
func isTestLog(log Log) bool {
	return log.Type == "test" || log.Type == "monitoring_only"
}

// New returns a LogList of all operators and all logs parsed from the file at
// the given path. The file must conform to the JSON Schema published by Google:
// https://www.gstatic.com/ct/log_list/v3/log_list_schema.json
func New(path string) (List, error) {
	file, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read CT Log List: %w", err)
	}

	return newHelper(file)
}

// newHelper is a helper to allow the core logic of `New()` to be unit tested
// without having to write files to disk.
func newHelper(file []byte) (List, error) {
	var parsed jsonLogList
	err := json.Unmarshal(file, &parsed)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CT Log List: %w", err)
	}

	result := make(List, 0)
	for _, op := range parsed.Operators {
		for _, log := range op.Logs {
			result = append(result, log.toLog(op.Name, log.URL))
		}
		for _, log := range op.TiledLogs {
			result = append(result, log.toLog(op.Name, log.SubmissionURL))
		}
	}

	return result, nil
}

// SubsetForPurpose returns a new log list containing only those logs whose
// names match those in the given list, and whose state is acceptable for the
// given purpose. It returns an error if any of the given names are not found
// in the starting list, or if the resulting list is too small to satisfy the
// Chrome "two operators" policy.
func (ll List) SubsetForPurpose(names []string, p purpose, submitToTestLogs bool) (List, error) {
	sub, err := ll.subset(names)
	if err != nil {
		return nil, err
	}

	res, err := sub.forPurpose(p, submitToTestLogs)
	if err != nil {
		return nil, err
	}

	return res, nil
}

// subset returns a new log list containing only those logs whose names match
// those in the given list. It returns an error if any of the given names are
// not found.
func (ll List) subset(names []string) (List, error) {
	res := make(List, 0)
	for _, name := range names {
		found := false
		for _, log := range ll {
			if log.Name == name {
				if found {
					return nil, fmt.Errorf("found multiple logs matching name %q", name)
				}
				found = true
				res = append(res, log)
			}
		}
		if !found {
			return nil, fmt.Errorf("no log found matching name %q", name)
		}
	}
	return res, nil
}

// forPurpose returns a new log list containing only those logs whose states are
// acceptable for the given purpose. Test logs are included only when
// submitToTestLogs is true. It returns an error if the purpose is Issuance or
// Validation and the set of remaining logs is too small to satisfy the Google
// "two operators" log policy.
func (ll List) forPurpose(p purpose, submitToTestLogs bool) (List, error) {
	res := make(List, 0)
	operators := make(map[string]struct{})

	// Test logs in Chrome's all_logs_list.json omit the "state" field. We
	// interpret this as stateUndefined, which causes usableForPurpose() to
	// return false. To account for this, we skip this check for test logs.
	for _, log := range ll {
		// Only consider test logs if we are submitting to test logs:
		if isTestLog(log) && !submitToTestLogs {
			continue
		}
		// Check the log is usable for a purpose.
		// But test logs aren't ever marked Usable.
		if !isTestLog(log) && !usableForPurpose(log.State, p) {
			continue
		}
		res = append(res, log)
		operators[log.Operator] = struct{}{}
	}

	if len(operators) < 2 && p != Informational {
		return nil, errors.New("log list does not have enough groups to satisfy Chrome policy")
	}

	return res, nil
}

// ForTime returns a new log list containing only those logs whose temporal
// intervals include the given certificate expiration timestamp.
func (ll List) ForTime(expiry time.Time) List {
	res := slices.Clone(ll)
	res = slices.DeleteFunc(res, func(l Log) bool {
		if (l.StartInclusive.IsZero() || l.StartInclusive.Equal(expiry) || l.StartInclusive.Before(expiry)) &&
			(l.EndExclusive.IsZero() || l.EndExclusive.After(expiry)) {
			return false
		}
		return true
	})
	return res
}

// Shuffle returns a new log list containing the exact same logs, but in a
// nearly-randomly-shuffled order.
func (ll List) Shuffle() List {
	res := slices.Clone(ll)
	rand.Shuffle(len(res), func(i int, j int) {
		res[i], res[j] = res[j], res[i]
	})
	return res
}

// GetByID returns the Log matching the given ID, or an error if no such
// log can be found.
func (ll List) GetByID(logID string) (Log, error) {
	for _, log := range ll {
		if log.Id == logID {
			return log, nil
		}
	}
	return Log{}, fmt.Errorf("no log with ID %q found", logID)
}

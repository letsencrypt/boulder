package loglist

import (
	"testing"
	"time"

	"github.com/jmhodges/clock"

	"github.com/letsencrypt/boulder/test"
)

func TestNew(t *testing.T) {
	t.Parallel()

	// "a2V5" is "key" and "aWQ=" is "id".
	input := `{
		"version": "1.2.3",
		"log_list_timestamp": "2026-01-01T00:00:00Z",
		"operators": [
			{
				"name": "Operator A",
				"email": ["a@example.com"],
				"logs": [
					{
						"description": "A Usable",
						"log_id": "aWQ=",
						"key": "a2V5",
						"url": "https://a.example/usable/",
						"mmd": 86400,
						"state": {"usable": {"timestamp": "2025-01-01T00:00:00Z"}},
						"temporal_interval": {
							"start_inclusive": "2026-01-01T00:00:00Z",
							"end_exclusive": "2026-07-01T00:00:00Z"
						}
					},
					{
						"description": "A ReadOnly",
						"log_id": "aWQ=",
						"key": "a2V5",
						"url": "https://a.example/readonly/",
						"state": {"readonly": {
							"timestamp": "2025-01-01T00:00:00Z",
							"final_tree_head": {"sha256_root_hash": "aWQ=", "tree_size": 5}
						}}
					},
					{"description": "A Pending", "url": "https://a.example/pending/", "state": {"pending": {}}},
					{"description": "A Qualified", "url": "https://a.example/qualified/", "state": {"qualified": {}}},
					{"description": "A Retired", "url": "https://a.example/retired/", "state": {"retired": {}}},
					{"description": "A Rejected", "url": "https://a.example/rejected/", "state": {"rejected": {}}},
					{"description": "A Unknown State", "url": "https://a.example/unknown/", "state": {"sunsetting": {}}},
					{"description": "A Test", "url": "https://a.example/test/", "log_type": "test"}
				],
				"tiled_logs": [
					{
						"description": "A Tiled",
						"log_id": "aWQ=",
						"key": "a2V5",
						"submission_url": "https://a.example/tiled/submit/",
						"monitoring_url": "https://a.example/tiled/monitor/",
						"state": {"usable": {"timestamp": "2025-01-01T00:00:00Z"}},
						"temporal_interval": {
							"start_inclusive": "2026-07-01T00:00:00Z",
							"end_exclusive": "2027-01-01T00:00:00Z"
						}
					}
				]
			},
			{
				"name": "Operator B",
				"tiled_logs": [
					{"description": "B Tiled", "submission_url": "https://b.example/submit/", "state": {"usable": {}}}
				]
			},
			{"name": "Operator With No Logs"}
		]
	}`

	jan := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	jul := time.Date(2026, time.July, 1, 0, 0, 0, 0, time.UTC)
	nextJan := time.Date(2027, time.January, 1, 0, 0, 0, 0, time.UTC)

	expected := List{
		Log{
			Operator: "Operator A", Name: "A Usable", Id: "aWQ=", Key: []byte("key"),
			Url: "https://a.example/usable/", State: stateUsable,
			StartInclusive: jan, EndExclusive: jul,
		},
		Log{
			Operator: "Operator A", Name: "A ReadOnly", Id: "aWQ=", Key: []byte("key"),
			Url: "https://a.example/readonly/", State: stateReadOnly,
		},
		Log{Operator: "Operator A", Name: "A Pending", Url: "https://a.example/pending/", State: statePending},
		Log{Operator: "Operator A", Name: "A Qualified", Url: "https://a.example/qualified/", State: stateQualified},
		Log{Operator: "Operator A", Name: "A Retired", Url: "https://a.example/retired/", State: stateRetired},
		Log{Operator: "Operator A", Name: "A Rejected", Url: "https://a.example/rejected/", State: stateRejected},
		Log{Operator: "Operator A", Name: "A Unknown State", Url: "https://a.example/unknown/", State: stateUndefined},
		Log{Operator: "Operator A", Name: "A Test", Url: "https://a.example/test/", State: stateUndefined, Type: "test"},
		// Tiled logs come after all of the same operator's RFC 6962 logs, and
		// use their submission URL.
		Log{
			Operator: "Operator A", Name: "A Tiled", Id: "aWQ=", Key: []byte("key"),
			Url: "https://a.example/tiled/submit/", State: stateUsable,
			StartInclusive: jul, EndExclusive: nextJan,
		},
		Log{Operator: "Operator B", Name: "B Tiled", Url: "https://b.example/submit/", State: stateUsable},
	}

	actual, err := newHelper([]byte(input))
	test.AssertNotError(t, err, "parsing valid log list")
	test.AssertDeepEquals(t, actual, expected)

	actual, err = newHelper([]byte(`{"operators": []}`))
	test.AssertNotError(t, err, "parsing empty log list")
	test.AssertEquals(t, len(actual), 0)

	for _, bad := range []string{
		``,
		`not json`,
		`{"operators": "nope"}`,
		`{"operators": [{"name": "A", "logs": [{"key": "!!! not base64 !!!"}]}]}`,
		`{"operators": [{"name": "A", "logs": [{"log_id": 12}]}]}`,
		`{"operators": [{"name": "A", "logs": [{"temporal_interval": {"start_inclusive": "yesterday"}}]}]}`,
	} {
		_, err = newHelper([]byte(bad))
		test.AssertError(t, err, "parsing malformed log list")
	}
}

// TestNewFromFile checks that we can load the log list used by the integration
// test environment.
func TestNewFromFile(t *testing.T) {
	t.Parallel()

	list, err := New("../../test/ct-test-srv/log_list.json")
	test.AssertNotError(t, err, "loading ct-test-srv log list")
	test.AssertEquals(t, len(list), 12)
	for _, log := range list {
		if log.Operator == "" || log.Name == "" || log.Id == "" || len(log.Key) == 0 || log.Url == "" {
			t.Errorf("log %q is missing required information: %+v", log.Name, log)
		}
	}

	_, err = New("../../test/ct-test-srv/does-not-exist.json")
	test.AssertError(t, err, "loading nonexistent log list")
}

func TestSubset(t *testing.T) {
	input := List{
		Log{Name: "Log A1"},
		Log{Name: "Log A2"},
		Log{Name: "Log B1"},
		Log{Name: "Log B2"},
		Log{Name: "Log C1"},
		Log{Name: "Log C2"},
	}

	actual, err := input.subset(nil)
	test.AssertNotError(t, err, "nil names should not error")
	test.AssertEquals(t, len(actual), 0)

	actual, err = input.subset([]string{})
	test.AssertNotError(t, err, "empty names should not error")
	test.AssertEquals(t, len(actual), 0)

	actual, err = input.subset([]string{"Other Log"})
	test.AssertError(t, err, "wrong name should result in error")
	test.AssertEquals(t, len(actual), 0)

	expected := List{
		Log{Name: "Log B1"},
		Log{Name: "Log A1"},
		Log{Name: "Log A2"},
	}
	actual, err = input.subset([]string{"Log B1", "Log A1", "Log A2"})
	test.AssertNotError(t, err, "normal usage should not error")
	test.AssertDeepEquals(t, actual, expected)
}

func TestForPurpose(t *testing.T) {
	input := List{
		Log{Name: "Log A1", Operator: "A", State: stateUsable},
		Log{Name: "Log A2", Operator: "A", State: stateRejected},
		Log{Name: "Log B1", Operator: "B", State: stateUsable},
		Log{Name: "Log B2", Operator: "B", State: stateRetired},
		Log{Name: "Log C1", Operator: "C", State: statePending},
		Log{Name: "Log C2", Operator: "C", State: stateReadOnly},
	}
	expected := List{
		Log{Name: "Log A1", Operator: "A", State: stateUsable},
		Log{Name: "Log B1", Operator: "B", State: stateUsable},
	}
	actual, err := input.forPurpose(Issuance, false)
	test.AssertNotError(t, err, "should have two acceptable logs")
	test.AssertDeepEquals(t, actual, expected)

	input = List{
		Log{Name: "Log A1", Operator: "A", State: stateUsable},
		Log{Name: "Log A2", Operator: "A", State: stateRejected},
		Log{Name: "Log B1", Operator: "B", State: stateQualified},
		Log{Name: "Log B2", Operator: "B", State: stateRetired},
		Log{Name: "Log C1", Operator: "C", State: statePending},
		Log{Name: "Log C2", Operator: "C", State: stateReadOnly},
	}
	_, err = input.forPurpose(Issuance, false)
	test.AssertError(t, err, "should only have one acceptable log")

	expected = List{
		Log{Name: "Log A1", Operator: "A", State: stateUsable},
		Log{Name: "Log C2", Operator: "C", State: stateReadOnly},
	}
	actual, err = input.forPurpose(Validation, false)
	test.AssertNotError(t, err, "should have two acceptable logs")
	test.AssertDeepEquals(t, actual, expected)

	expected = List{
		Log{Name: "Log A1", Operator: "A", State: stateUsable},
		Log{Name: "Log B1", Operator: "B", State: stateQualified},
		Log{Name: "Log C1", Operator: "C", State: statePending},
	}
	actual, err = input.forPurpose(Informational, false)
	test.AssertNotError(t, err, "should have three acceptable logs")
	test.AssertDeepEquals(t, actual, expected)

	input = List{
		Log{Name: "Log A1", Operator: "A", State: stateUsable},
		Log{Name: "Log B1", Operator: "B", State: stateUsable},
		Log{Name: "Log T1", Operator: "T", Type: "test", State: stateUndefined},
		Log{Name: "Log M1", Operator: "M", Type: "monitoring_only", State: stateUndefined},
	}
	expected = List{
		Log{Name: "Log A1", Operator: "A", State: stateUsable},
		Log{Name: "Log B1", Operator: "B", State: stateUsable},
	}
	actual, err = input.forPurpose(Issuance, false)
	test.AssertNotError(t, err, "should have two acceptable logs with submitToTestLogs=[false]")
	test.AssertDeepEquals(t, actual, expected)

	expected = List{
		Log{Name: "Log A1", Operator: "A", State: stateUsable},
		Log{Name: "Log B1", Operator: "B", State: stateUsable},
		Log{Name: "Log T1", Operator: "T", Type: "test", State: stateUndefined},
		Log{Name: "Log M1", Operator: "M", Type: "monitoring_only", State: stateUndefined},
	}
	actual, err = input.forPurpose(Issuance, true)
	test.AssertNotError(t, err, "should have two acceptable logs with submitToTestLogs=[true]")
	test.AssertDeepEquals(t, actual, expected)
}

func TestForTime(t *testing.T) {
	fc := clock.NewFake()
	fc.Set(time.Now())

	input := List{
		Log{Name: "Fully Bound", StartInclusive: fc.Now().Add(-time.Hour), EndExclusive: fc.Now().Add(time.Hour)},
		Log{Name: "Open End", StartInclusive: fc.Now().Add(-time.Hour)},
		Log{Name: "Open Start", EndExclusive: fc.Now().Add(time.Hour)},
		Log{Name: "Fully Open"},
	}

	expected := List{
		Log{Name: "Fully Bound", StartInclusive: fc.Now().Add(-time.Hour), EndExclusive: fc.Now().Add(time.Hour)},
		Log{Name: "Open End", StartInclusive: fc.Now().Add(-time.Hour)},
		Log{Name: "Open Start", EndExclusive: fc.Now().Add(time.Hour)},
		Log{Name: "Fully Open"},
	}
	actual := input.ForTime(fc.Now())
	test.AssertDeepEquals(t, actual, expected)

	expected = List{
		Log{Name: "Fully Bound", StartInclusive: fc.Now().Add(-time.Hour), EndExclusive: fc.Now().Add(time.Hour)},
		Log{Name: "Open End", StartInclusive: fc.Now().Add(-time.Hour)},
		Log{Name: "Open Start", EndExclusive: fc.Now().Add(time.Hour)},
		Log{Name: "Fully Open"},
	}
	actual = input.ForTime(fc.Now().Add(-time.Hour))
	test.AssertDeepEquals(t, actual, expected)

	expected = List{
		Log{Name: "Open Start", EndExclusive: fc.Now().Add(time.Hour)},
		Log{Name: "Fully Open"},
	}
	actual = input.ForTime(fc.Now().Add(-2 * time.Hour))
	test.AssertDeepEquals(t, actual, expected)

	expected = List{
		Log{Name: "Open End", StartInclusive: fc.Now().Add(-time.Hour)},
		Log{Name: "Fully Open"},
	}
	actual = input.ForTime(fc.Now().Add(time.Hour))
	test.AssertDeepEquals(t, actual, expected)
}

func TestShuffle(t *testing.T) {
	input := List{
		Log{Name: "Log A1"},
		Log{Name: "Log A2"},
		Log{Name: "Log B1"},
		Log{Name: "Log B2"},
		Log{Name: "Log C1"},
		Log{Name: "Log C2"},
	}

	foundIndices := make(map[string]map[int]int)
	for _, log := range input {
		foundIndices[log.Name] = make(map[int]int)
	}

	for range 100 {
		actual := input.Shuffle()
		for index, log := range actual {
			foundIndices[log.Name][index]++
		}
	}

	for name, counts := range foundIndices {
		for index, count := range counts {
			if count == 0 {
				t.Errorf("Log %s appeared at index %d too few times", name, index)
			}
		}
	}
}

func TestGetByID(t *testing.T) {
	input := List{
		Log{Name: "Log A1", Id: "ID A1"},
		Log{Name: "Log B1", Id: "ID B1"},
	}

	expected := Log{Name: "Log A1", Id: "ID A1"}
	actual, err := input.GetByID("ID A1")
	test.AssertNotError(t, err, "should have found log")
	test.AssertDeepEquals(t, actual, expected)

	_, err = input.GetByID("Other ID")
	test.AssertError(t, err, "should not have found log")
}

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/letsencrypt/boulder/cmd"
	"github.com/letsencrypt/boulder/test"
)

// TestMain allows the test binary to stand in for the boulder binary: if
// BOULDER_TEST_RUN_MAIN is set, it calls main() instead of running the tests.
func TestMain(m *testing.M) {
	if os.Getenv("BOULDER_TEST_RUN_MAIN") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// TestConfigValidation checks that each of the components which register a
// validation tagged Config struct at init time can be used to successfully
// validate their corresponding test configuration files.
func TestConfigValidation(t *testing.T) {
	configPath := "../../test/config"
	if os.Getenv("BOULDER_CONFIG_DIR") == "test/config-next" {
		configPath = "../../test/config-next"
	}

	// Each component is a set of `cmd` package name and a list of paths to
	// configuration files to validate.
	components := make(map[string][]string)

	// For each component, add the paths to the configuration files to validate.
	// By default we assume that the configuration file is named after the
	// component. However, there are some exceptions to this rule. We've added
	// special cases for these components.
	for _, cmdName := range cmd.AvailableConfigValidators() {
		var fileNames []string
		switch cmdName {
		case "boulder-ca":
			fileNames = []string{"ca.json"}
		case "boulder-mtca":
			fileNames = []string{
				"mtca-1.json",
				"mtca-2.json",
			}
		case "boulder-mtcb":
			fileNames = []string{"mtcb.json"}
		case "boulder-observer":
			fileNames = []string{"observer.yml"}
		case "boulder-publisher":
			fileNames = []string{"publisher.json"}
		case "boulder-mtpublisher":
			fileNames = []string{
				"mtpublisher-1.json",
				"mtpublisher-2.json",
			}
		case "boulder-ra":
			fileNames = []string{"ra.json"}
		case "boulder-sa":
			fileNames = []string{"sa.json"}
		case "boulder-va":
			fileNames = []string{"va.json"}
		case "remoteva":
			fileNames = []string{
				"remoteva-a.json",
				"remoteva-b.json",
				"remoteva-c.json",
				"remoteva-d.json",
				"remoteva-e.json",
			}
		case "boulder-wfe2":
			fileNames = []string{"wfe2.json"}
		case "sfe":
			fileNames = []string{"sfe.json"}
		case "nonce-service":
			fileNames = []string{
				"nonce-a.json",
				"nonce-b.json",
			}
		default:
			fileNames = []string{cmdName + ".json"}
		}
		components[cmdName] = append(components[cmdName], fileNames...)
	}
	t.Parallel()
	for cmdName, paths := range components {
		for _, path := range paths {
			t.Run(path, func(t *testing.T) {
				err := readAndValidateConfigFile(cmdName, fmt.Sprintf("%s/%s", configPath, path))
				test.AssertNotError(t, err, fmt.Sprintf("Failed to validate config file %q", path))
			})
		}
	}
}

// setArgs replaces os.Args for the duration of the test.
func setArgs(t *testing.T, args ...string) {
	t.Helper()
	orig := os.Args
	t.Cleanup(func() { os.Args = orig })
	os.Args = args
}

func writeConfig(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	err := os.WriteFile(path, []byte(content), 0o600)
	test.AssertNotError(t, err, "writing config file")
	return path
}

// TestCheckConfig checks that the -checkConfig flag reports whether the config
// file is valid, and never starts the component.
func TestCheckConfig(t *testing.T) {
	validJSON := "../../test/config/crl-storer.json"
	validYAML := "../../test/config/observer.yml"
	unknownField := writeConfig(t, "unknown.json", `{"notARealField": true}`)
	failsTags := writeConfig(t, "tags.json", `{}`)
	failsTagsYAML := writeConfig(t, "tags.yml", "debugaddr: \":8040\"\n")

	testCases := []struct {
		name    string
		command string
		args    []string
		// wantErr is a substring of the expected stderr. If empty, the check is
		// expected to succeed and print nothing.
		wantErr string
	}{
		{"valid", "crl-storer", []string{"-checkConfig", "-config", validJSON}, ""},
		{"valid, double dashes", "crl-storer", []string{"--checkConfig", "--config", validJSON}, ""},
		{"valid, flag last", "crl-storer", []string{"-config=" + validJSON, "-checkConfig"}, ""},
		{"valid YAML", "boulder-observer", []string{"-checkConfig", "-config", validYAML}, ""},
		{"unknown field", "crl-storer", []string{"-checkConfig", "-config", unknownField}, "notARealField"},
		{"fails validate tags", "crl-storer", []string{"-checkConfig", "-config", failsTags}, "failed on the 'required' tag"},
		{"fails validate tags, double dashes", "crl-storer", []string{"--checkConfig", "--config", failsTags}, "failed on the 'required' tag"},
		{"YAML fails validate tags", "boulder-observer", []string{"-checkConfig", "-config", failsTagsYAML}, "Error:Field validation"},
		{"nonexistent file", "crl-storer", []string{"-checkConfig", "-config", "/does/not/exist.json"}, "no such file"},
		{"no config flag", "crl-storer", []string{"-checkConfig"}, "requires a config file"},
		{"no config value", "crl-storer", []string{"-checkConfig", "-config"}, "requires a config file"},
		{"config value is the check flag", "crl-storer", []string{"-config", "-checkConfig"}, "no such file"},
		{"no validator, crl-checker", "crl-checker", []string{"-checkConfig", "-config", validJSON}, "does not have a config validator"},
		{"no validator, reversed-hostname-checker", "reversed-hostname-checker", []string{"-checkConfig", "-config", validJSON}, "does not have a config validator"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setArgs(t, append([]string{tc.command}, tc.args...)...)

			started := false
			var stderr bytes.Buffer
			code := runCommand(tc.command, func() { started = true }, &stderr)

			test.Assert(t, !started, "component was started")
			if tc.wantErr == "" {
				test.AssertEquals(t, stderr.String(), "")
				test.AssertEquals(t, code, 0)
			} else {
				test.AssertContains(t, stderr.String(), tc.wantErr)
				test.AssertEquals(t, code, 1)
			}
		})
	}
}

// TestRunCommandUnknownSubcommand checks that an unknown subcommand is an error
// both with and without the -checkConfig flag.
func TestRunCommandUnknownSubcommand(t *testing.T) {
	for _, args := range [][]string{
		{"-config", "../../test/config/crl-storer.json"},
		{"-checkConfig", "-config", "../../test/config/crl-storer.json"},
	} {
		setArgs(t, append([]string{"not-a-component"}, args...)...)
		var stderr bytes.Buffer
		code := runCommand("not-a-component", cmd.LookupCommand("not-a-component"), &stderr)
		test.AssertEquals(t, code, 1)
		test.AssertEquals(t, stderr.String(), "Unknown subcommand \"not-a-component\".\n")
	}
}

// TestRunCommandWithoutCheckConfig checks that, without the -checkConfig flag,
// a component is started unless it was given an invalid config file.
func TestRunCommandWithoutCheckConfig(t *testing.T) {
	invalid := writeConfig(t, "invalid.json", `{}`)

	testCases := []struct {
		name      string
		command   string
		args      []string
		wantStart bool
	}{
		{"valid", "crl-storer", []string{"-config", "../../test/config/crl-storer.json"}, true},
		{"no config flag", "crl-storer", nil, true},
		{"no validator", "crl-checker", []string{"-config", invalid}, true},
		{"invalid", "crl-storer", []string{"-config", invalid}, false},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setArgs(t, append([]string{tc.command}, tc.args...)...)

			started := false
			var stderr bytes.Buffer
			code := runCommand(tc.command, func() { started = true }, &stderr)

			test.AssertEquals(t, started, tc.wantStart)
			if tc.wantStart {
				test.AssertEquals(t, stderr.String(), "")
				test.AssertEquals(t, code, 0)
			} else {
				test.AssertContains(t, stderr.String(), "Error validating config file")
				test.AssertEquals(t, code, 1)
			}
		})
	}
}

// TestCheckConfigExitStatus checks the exit status and output of the boulder
// binary's real main() when it is given the -checkConfig flag.
func TestCheckConfigExitStatus(t *testing.T) {
	testCases := []struct {
		name       string
		args       []string
		wantCode   int
		wantStderr string
	}{
		{"valid", []string{"crl-storer", "-checkConfig", "-config", "../../test/config/crl-storer.json"}, 0, ""},
		{"invalid", []string{"crl-storer", "-checkConfig", "-config", writeConfig(t, "invalid.json", `{}`)}, 1, "failed on the 'required' tag"},
		{"unknown subcommand", []string{"not-a-component", "-checkConfig", "-config", "../../test/config/crl-storer.json"}, 1, "Unknown subcommand"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// If the component is started it may run forever, so set a deadline.
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()

			c := exec.CommandContext(ctx, os.Args[0], tc.args...) //nolint:gosec // os.Args is untrusted but we're okay with that in test code
			c.Env = append(os.Environ(), "BOULDER_TEST_RUN_MAIN=1")
			var stdout, stderr bytes.Buffer
			c.Stdout = &stdout
			c.Stderr = &stderr

			err := c.Run()
			var exitErr *exec.ExitError
			if err != nil && !errors.As(err, &exitErr) {
				t.Fatalf("running main(): %s", err)
			}

			test.AssertEquals(t, c.ProcessState.ExitCode(), tc.wantCode)
			test.AssertEquals(t, stdout.String(), "")
			if tc.wantStderr == "" {
				test.AssertEquals(t, stderr.String(), "")
			} else {
				test.AssertContains(t, stderr.String(), tc.wantStderr)
			}
		})
	}
}

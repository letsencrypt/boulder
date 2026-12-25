package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	_ "github.com/letsencrypt/boulder/cmd/bad-key-revoker"
	_ "github.com/letsencrypt/boulder/cmd/boulder-ca"
	_ "github.com/letsencrypt/boulder/cmd/boulder-mtca"
	_ "github.com/letsencrypt/boulder/cmd/boulder-mtcb"
	_ "github.com/letsencrypt/boulder/cmd/boulder-mtpublisher"
	_ "github.com/letsencrypt/boulder/cmd/boulder-observer"
	_ "github.com/letsencrypt/boulder/cmd/boulder-publisher"
	_ "github.com/letsencrypt/boulder/cmd/boulder-ra"
	_ "github.com/letsencrypt/boulder/cmd/boulder-sa"
	_ "github.com/letsencrypt/boulder/cmd/boulder-va"
	_ "github.com/letsencrypt/boulder/cmd/boulder-wfe2"
	_ "github.com/letsencrypt/boulder/cmd/cert-checker"
	_ "github.com/letsencrypt/boulder/cmd/crl-checker"
	_ "github.com/letsencrypt/boulder/cmd/crl-storer"
	_ "github.com/letsencrypt/boulder/cmd/crl-updater"
	_ "github.com/letsencrypt/boulder/cmd/email-exporter"
	_ "github.com/letsencrypt/boulder/cmd/log-validator"
	_ "github.com/letsencrypt/boulder/cmd/nonce-service"
	_ "github.com/letsencrypt/boulder/cmd/remoteva"
	_ "github.com/letsencrypt/boulder/cmd/reversed-hostname-checker"
	_ "github.com/letsencrypt/boulder/cmd/sfe"
	"github.com/letsencrypt/boulder/core"

	"github.com/letsencrypt/boulder/cmd"
)

// readAndValidateConfigFile uses the ConfigValidator registered for the given
// command to validate the provided config file. If the command does not have a
// registered ConfigValidator, this function does nothing.
func readAndValidateConfigFile(name, filename string) error {
	cv := cmd.LookupConfigValidator(name)
	if cv == nil {
		return nil
	}
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer file.Close()
	if name == "boulder-observer" {
		// Only the boulder-observer uses YAML config files.
		return cmd.ValidateYAMLConfig(cv, file)
	}
	return cmd.ValidateJSONConfig(cv, file)
}

// getConfigPath returns the path to the config file if it was provided as a
// command line flag. If the flag was not provided, it returns an empty string.
func getConfigPath() string {
	for i := range len(os.Args) {
		arg := os.Args[i]
		if arg == "--config" || arg == "-config" {
			if i+1 < len(os.Args) {
				return os.Args[i+1]
			}
		}
		config, ok := strings.CutPrefix(arg, "--config=")
		if ok {
			return config
		}
		config, ok = strings.CutPrefix(arg, "-config=")
		if ok {
			return config
		}
	}
	return ""
}

// checkConfigRequested returns true if the -checkConfig flag was provided on the
// command line.
func checkConfigRequested() bool {
	return slices.Contains(os.Args, "--checkConfig") || slices.Contains(os.Args, "-checkConfig")
}

// checkConfig validates the config file for the given command. Unlike
// readAndValidateConfigFile, it returns an error if there is nothing to validate
// or no ConfigValidator to validate it with, so that a nil error always means
// that the file was actually checked.
func checkConfig(command, config string) error {
	if cmd.LookupConfigValidator(command) == nil {
		return fmt.Errorf("command %q does not have a config validator", command)
	}
	if config == "" {
		return errors.New("-checkConfig requires a config file, provided with -config")
	}
	err := readAndValidateConfigFile(command, config)
	if err != nil {
		return fmt.Errorf("validating config file %q for command %q: %w", config, command, err)
	}
	return nil
}

// runCommand validates the config file named in os.Args, if there is one and the
// command has a registered ConfigValidator, and then calls commandFunc, the
// function registered for the given command. If the -checkConfig flag is present
// in os.Args, it returns after validation, without calling commandFunc. Errors
// are written to stderr. It returns the status code that the process should exit
// with.
func runCommand(command string, commandFunc func(), stderr io.Writer) int {
	if commandFunc == nil {
		fmt.Fprintf(stderr, "Unknown subcommand %q.\n", command)
		return 1
	}

	config := getConfigPath()

	if checkConfigRequested() {
		// The components don't know about this flag, so it must be handled before
		// commandFunc parses the command line.
		err := checkConfig(command, config)
		if err != nil {
			fmt.Fprintf(stderr, "Error checking config: %s\n", err)
			return 1
		}
		return 0
	}

	if config != "" {
		// Config flag passed.
		err := readAndValidateConfigFile(command, config)
		if err != nil {
			fmt.Fprintf(stderr, "Error validating config file %q for command %q: %s\n", config, command, err)
			return 1
		}
	}

	commandFunc()
	return 0
}

var boulderUsage = fmt.Sprintf(`Usage: %s <subcommand> [flags]

  Each boulder component has its own subcommand. Use --list to see
  a list of the available components. Use <subcommand> --help to
  see the usage for a specific component. Use <subcommand>
  -checkConfig -config <file> to validate a component's config
  file without starting the component.
`,
	core.Command())

func main() {
	defer cmd.AuditPanic()

	go cmd.MemoryMonitor()

	if len(os.Args) <= 1 {
		// No arguments passed.
		fmt.Fprint(os.Stderr, boulderUsage)
		return
	}

	if os.Args[1] == "--help" || os.Args[1] == "-help" {
		// Help flag passed.
		fmt.Fprint(os.Stderr, boulderUsage)
		return
	}

	if os.Args[1] == "--list" || os.Args[1] == "-list" {
		// List flag passed.
		for _, c := range cmd.AvailableCommands() {
			fmt.Println(c)
		}
		return
	}

	// Remove the subcommand from the arguments.
	command := os.Args[1]
	os.Args = os.Args[1:]

	code := runCommand(command, cmd.LookupCommand(command), os.Stderr)
	if code != 0 || checkConfigRequested() {
		// When checking a config, exit directly even on success. Returning would
		// run AuditPanic, which writes to syslog and panics if it isn't available,
		// as may be the case on a host which doesn't run Boulder.
		os.Exit(code)
	}
}

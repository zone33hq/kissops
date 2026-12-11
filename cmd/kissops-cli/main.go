// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Command kissops-cli is the KissOPS CLI: monitoring as code. `kissops-cli apply`
// makes a KissOPS server match a kissops.yaml file and hands the application
// its one secret, KISSOPS_DSN. init, validate and schema help write the file,
// and export writes it for a project set up in the UI; login and apikey manage
// the API keys apply authenticates with; mcp serves the read-only agent API
// to an AI agent.
//
// The work is done by internal/apply and internal/apiclient. This package
// reads flags, files, credentials and the terminal, and prints.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, os.Getenv))
}

// run runs the command line args, without the program name, and returns the
// exit code: 0 on success, 2 for `apply --dry-run --detailed-exitcode` with
// changes pending, and 1 for every error, usage errors included, so that
// nothing else passes for pending changes.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) int {
	return newCLI(stdin, stdout, stderr, getenv).dispatch(args)
}

const usage = `kissops-cli — KissOPS monitoring as code

Usage:
  kissops-cli init [-f kissops.yaml] [--project SLUG] [--host URL]
        Write a commented kissops.yaml. Never overwrites a file.
  kissops-cli validate [-f kissops.yaml] [--env-file PATH]
        Check kissops.yaml offline. A variable that is not set is only a warning.
  kissops-cli apply [-f kissops.yaml] [--dry-run] [--prune] [--yes] [--detailed-exitcode]
                [--rotate] [--ingest-url URL] [--env-file PATH] [--out PATH]
                [--output dotenv|json|github] [--host URL] [--token KEY]
        Make the server match kissops.yaml, then hand on the application's
        environment: KISSOPS_DSN.
  kissops-cli export --project SLUG [-o FILE] [--force] [--host URL] [--token KEY]
        Write the kissops.yaml of a project as the server has it, to adopt a
        project set up in the UI: applying the file changes nothing.
  kissops-cli login [--host URL] [--email EMAIL] [--token KEY]
        Log in with your email and password and save a new API key to
        ~/.kissops/config.json. The password is never stored.
  kissops-cli apikey create --name NAME | list | revoke ID  [--host URL] [--email EMAIL]
        Manage the org's API keys, as an owner or admin: asks for your email
        and password.
  kissops-cli agent-key create --name NAME --project SLUG --signals LIST | list | revoke ID|NAME
                    [--host URL] [--email EMAIL]
        Manage your personal agent keys for AI agents (kissops-cli mcp): asks for
        your email and password. Any member can create a read key.
  kissops-cli schema
        Print the JSON Schema of kissops.yaml.
  kissops-cli mcp [--host URL] [--token KEY]
        Serve KissOPS to an AI agent over MCP on stdin and stdout, read-only,
        with an agent key (kagt_…) from --token or KISSOPS_AGENT_TOKEN.

Run kissops-cli <command> -h for the flags of a command.

In kissops.yaml, a section you declare is managed: what it does not name is
reported, and deleted with --prune ([] declares an empty list). A section you
leave out, or write without a value ("cron:"), is not touched. The channels
alerts.notify created and no longer lists are deleted on every apply.

${NAME} variables come from the shell, then from the .env file next to
kissops.yaml (or --env-file).
Server and API key: --host/--token, else KISSOPS_HOST/KISSOPS_TOKEN, else
~/.kissops/config.json. kissops-cli mcp takes only the host from there: its agent
key comes from --token or KISSOPS_AGENT_TOKEN.
Exit codes: 0 success, 1 error, 2 changes pending (apply --dry-run --detailed-exitcode).
`

// cli is one run of the command line: its streams, its environment and
// whether a person is at the terminal.
type cli struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	getenv         func(string) string
	// interactive reports that stdin is a terminal: apply asks before
	// changing anything and prints next steps, login and apikey may ask for
	// a password.
	interactive bool
	// ask, when set, answers the email and password prompts in place of the
	// terminal, even without one. Tests set it.
	ask *prompter
	// lines reads answers from stdin; made on the first question.
	lines *bufio.Reader
}

func newCLI(stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string) *cli {
	return &cli{stdin: stdin, stdout: stdout, stderr: stderr, getenv: getenv, interactive: isTerminal(stdin)}
}

// dispatch runs the command args name and returns the exit code.
func (c *cli) dispatch(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(c.stderr, usage)
		return 1
	}
	var cmd func([]string) error
	switch args[0] {
	case "init":
		cmd = c.initFile
	case "validate":
		cmd = c.validate
	case "apply":
		cmd = c.apply
	case "export":
		cmd = c.export
	case "login":
		cmd = c.login
	case "apikey":
		cmd = c.apikey
	case "agent-key":
		cmd = c.agentKey
	case "schema":
		cmd = c.schema
	case "mcp":
		cmd = c.mcpServe
	case "-h", "-help", "--help", "help":
		fmt.Fprint(c.stdout, usage)
		return 0
	default:
		fmt.Fprintf(c.stderr, "kissops-cli: unknown command %q\n\n%s", args[0], usage)
		return 1
	}
	err := cmd(args[1:])
	var status exitStatus
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &status):
		return int(status)
	case !errors.Is(err, errReported):
		fmt.Fprintf(c.stderr, "kissops-cli: %v\n", err)
	}
	return 1
}

// exitStatus ends a command that did not fail with a code other than 0.
type exitStatus int

func (s exitStatus) Error() string { return fmt.Sprintf("exit status %d", int(s)) }

// errReported fails a command whose error is already printed, such as a bad
// flag, which the flag package prints with the usage.
var errReported = errors.New("error already reported")

// newFlags returns the flag set of a command. Its -h prints text, then the
// flags, on stderr.
func (c *cli) newFlags(name, text string) *flag.FlagSet {
	fl := flag.NewFlagSet(name, flag.ContinueOnError)
	fl.SetOutput(c.stderr)
	fl.Usage = func() {
		fmt.Fprint(c.stderr, text)
		hasFlags := false
		fl.VisitAll(func(*flag.Flag) { hasFlags = true })
		if hasFlags {
			fmt.Fprint(c.stderr, "\nFlags:\n")
			fl.PrintDefaults()
		}
	}
	return fl
}

// parseArgs parses args, flags and positional arguments in any order, and
// returns the positional ones.
func parseArgs(fl *flag.FlagSet, args []string) ([]string, error) {
	var positional []string
	for {
		if err := fl.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, errReported
		}
		if fl.NArg() == 0 {
			return positional, nil
		}
		positional = append(positional, fl.Arg(0))
		args = fl.Args()[1:]
	}
}

// parseNoArgs parses args and refuses positional arguments, which a command
// taking none would otherwise ignore.
func parseNoArgs(fl *flag.FlagSet, args []string) error {
	positional, err := parseArgs(fl, args)
	if err == nil && len(positional) > 0 {
		err = fmt.Errorf("%s: unexpected argument %q", fl.Name(), positional[0])
	}
	return err
}

// plural is "1 key" or "3 keys".
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

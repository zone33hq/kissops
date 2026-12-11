// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/zone33hq/kissops/internal/apply"
)

// prompter answers the questions of a password login.
type prompter struct {
	email    func() (string, error)
	password func() (string, error)
}

// isTerminal reports whether r is a terminal.
func isTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// prompts returns c.ask when set, else questions on the terminal: asked on
// stderr, so stdout keeps only what the command prints, and answered on
// stdin. Without a terminal it fails with notInteractive: a password is never
// read from a pipe.
func (c *cli) prompts(notInteractive string) (prompter, error) {
	if c.ask != nil {
		return *c.ask, nil
	}
	f, ok := c.stdin.(*os.File)
	if !ok || !c.interactive {
		return prompter{}, errors.New(notInteractive)
	}
	return prompter{
		email:    func() (string, error) { return c.readLine("Email: ") },
		password: func() (string, error) { return readPassword(f, c.stderr) },
	}, nil
}

// readLine asks prompt on stderr and reads a line from stdin, without its
// line ending. At the end of the input it returns the last line, or io.EOF
// when there is none.
func (c *cli) readLine(prompt string) (string, error) {
	fmt.Fprint(c.stderr, prompt)
	if c.lines == nil {
		c.lines = bufio.NewReader(c.stdin)
	}
	line, err := c.lines.ReadString('\n')
	if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// readPassword reads a password from the terminal f without echoing it,
// asking on stderr. A piped password is refused before it gets here.
func readPassword(f *os.File, stderr io.Writer) (string, error) {
	fmt.Fprint(stderr, "Password: ")
	b, err := term.ReadPassword(int(f.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// confirm asks, after the plan, whether to make its changes: only y or yes
// agrees.
func (c *cli) confirm([]apply.Change) bool {
	answer, err := c.readLine("Apply these changes? [y/N] ")
	if err != nil {
		fmt.Fprintln(c.stderr)
		return false
	}
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return true
	}
	return false
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/zone33hq/kissops/internal/apiclient"
	"github.com/zone33hq/kissops/internal/apply"
)

const exportUsage = `Usage: kissops-cli export --project SLUG [-o FILE] [--force] [--host URL] [--token KEY]

Write the kissops.yaml of a project as the server has it, to adopt a project
set up in the UI: kissops-cli apply of the file right after changes nothing. The
file goes to stdout, or to FILE (mode 0644), never overwritten without
--force. Notes go to stderr.

Secrets and personal data stay out of the file, which is meant to be
committed. These are written as variables, which the notes list:
  ${KISSOPS_SLACK_<n>}, ${KISSOPS_WEBHOOK_<n>}, …   a webhook URL, which the
                                                   server never shows
  ${KISSOPS_<PRESET>_<n>_<KEY>}  a secret param of a url_fixed preset (ntfy,
                                 pushover, …), e.g. ${KISSOPS_NTFY_1_TOKEN}
  ${KISSOPS_UPTIME_<n>}         an uptime URL holding credentials or query
                                parameters
  ${KISSOPS_NOTIFY_EMAIL_<n>}   an alerts.notify email address
Set each, in the shell or in the .env next to kissops.yaml, before applying.
`

func (c *cli) export(args []string) error {
	fl := c.newFlags("export", exportUsage)
	project := fl.String("project", "", "slug of the project to export (required)")
	out := fl.String("o", "", "write the file to this path instead of stdout")
	force := fl.Bool("force", false, "overwrite the -o file when it exists")
	host := fl.String("host", "", "KissOPS base URL (default: $KISSOPS_HOST, else the saved host)")
	token := fl.String("token", "", "API key (default: $KISSOPS_TOKEN, else the saved key)")
	if err := parseNoArgs(fl, args); err != nil {
		return err
	}
	if *project == "" {
		return errors.New("export: --project is required")
	}
	if *out != "" && !*force {
		if _, err := os.Lstat(*out); err == nil { // checked before asking the server
			return existsError(*out)
		}
	}
	h, t := c.resolve(*host, *token)
	if h == "" || t == "" {
		return errors.New("no server to export from: pass --host and --token, set KISSOPS_HOST and KISSOPS_TOKEN, or run kissops-cli login")
	}

	// The notes come after the file, so that on a terminal it does not scroll
	// them away, and before an error.
	var notes bytes.Buffer
	defer func() { _, _ = c.stderr.Write(notes.Bytes()) }()
	schemaURL := strings.TrimRight(h, "/") + "/schema/kissops.json"
	file, _, err := apply.Export(context.Background(), apiclient.New(h, t), *project, schemaURL, &notes)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err := c.stdout.Write(file)
		return err
	}
	if err := writeExport(*out, file, *force); err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Wrote %s for project %q.\n", *out, *project)
	return nil
}

// writeExport writes file to path, mode 0644: a new file, or with force any
// file. Without force, O_EXCL also refuses a file created since the check.
func writeExport(path string, file []byte, force bool) error {
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o644)
	if errors.Is(err, fs.ErrExist) {
		return existsError(path)
	}
	if err != nil {
		return err
	}
	_, err = f.Write(file)
	return errors.Join(err, f.Close())
}

func existsError(path string) error {
	return fmt.Errorf("%s already exists: pass --force to overwrite it", path)
}

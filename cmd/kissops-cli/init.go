// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/zone33hq/kissops/internal/apply"
)

const initUsage = `Usage: kissops-cli init [-f kissops.yaml] [--project SLUG] [--host URL]

Write a commented kissops.yaml for a project; never overwrite a file. The
schema header points at your KissOPS host when one is known (--host,
KISSOPS_HOST or kissops-cli login), so that editors complete and check the file.
`

// placeholderSchemaURL is the schema header when no host is known.
const placeholderSchemaURL = "https://YOUR-KISSOPS-HOST/schema/kissops.json"

func (c *cli) initFile(args []string) error {
	fl := c.newFlags("init", initUsage)
	file := fl.String("f", "kissops.yaml", "path of the file to write")
	project := fl.String("project", "", "project slug (default: the name of the directory the file goes in)")
	host := fl.String("host", "", "KissOPS base URL for the schema header (default: $KISSOPS_HOST, else the saved host)")
	if err := parseNoArgs(fl, args); err != nil {
		return err
	}
	slug := *project
	if slug == "" {
		abs, err := filepath.Abs(*file)
		if err != nil {
			return err
		}
		dir := filepath.Base(filepath.Dir(abs))
		if slug = slugify(dir); slug == "" {
			return fmt.Errorf("cannot make a project slug of the directory name %q: pass --project", dir)
		}
	}
	schemaURL := placeholderSchemaURL
	if h, _ := c.resolve(*host, ""); h != "" {
		schemaURL = strings.TrimRight(h, "/") + "/schema/kissops.json"
	}
	content, err := apply.RenderInit(slug, schemaURL)
	if err != nil {
		return err
	}

	// O_EXCL: never overwrite, not even a file created in the meantime.
	f, err := os.OpenFile(*file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s already exists: not overwriting it", *file)
	}
	if err != nil {
		return err
	}
	_, err = f.Write(content)
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(*file)
		return err
	}
	c.initNextSteps(*file, slug, schemaURL == placeholderSchemaURL)
	return nil
}

// initNextSteps tells what to do with the file init wrote.
func (c *cli) initNextSteps(file, slug string, placeholder bool) {
	flagF := ""
	if file != "kissops.yaml" {
		flagF = " -f " + file
	}
	envFile := filepath.Join(filepath.Dir(file), ".env")
	var b strings.Builder
	fmt.Fprintf(&b, "Wrote %s for project %q.\n\nNext steps:\n", file, slug)
	b.WriteString("  1. Uncomment the sections you need. ${NAME} values come from the shell, then from " + envFile + ".\n")
	if placeholder {
		b.WriteString("     Replace YOUR-KISSOPS-HOST in the first line with your KissOPS host, for completion in your editor.\n")
	}
	b.WriteString("  2. Check the file:      kissops-cli validate" + flagF + "\n")
	b.WriteString("  3. Preview the changes: kissops-cli apply --dry-run" + flagF + "\n")
	b.WriteString("  4. Apply them:          kissops-cli apply" + flagF + " --out " + envFile + "   (writes KISSOPS_DSN to " + envFile + ")\n")
	fmt.Fprint(c.stderr, b.String())
}

// slugify lower-cases name and turns every run of characters outside [a-z0-9]
// into one dash, with none at either end: "My Shop_App" is my-shop-app.
func slugify(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			dash = b.Len() > 0
			continue
		}
		if dash {
			b.WriteByte('-')
			dash = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

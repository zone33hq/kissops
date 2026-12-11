// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"bytes"
	_ "embed"
	"fmt"
	"net/http"
	"text/template"
)

// SchemaJSON is the JSON Schema (draft 2020-12) of kissops.yaml. Editors fetch
// it from GET /schema/kissops.json, named in the yaml-language-server header
// that `kissops-cli init` writes.
//
//go:embed schema.json
var SchemaJSON []byte

// ServeSchema serves SchemaJSON. The route is public: the schema is identical
// for every org, and editors fetch it without a session.
func ServeSchema(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/schema+json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(SchemaJSON)
}

//go:embed init.yaml
var initYAML string

var initTemplate = template.Must(template.New("init.yaml").Parse(initYAML))

// RenderInit renders the kissops.yaml that `kissops-cli init` writes: the schema
// header, the project slug and a commented-out example of every section. The
// result loads and validates as it is.
func RenderInit(slug, schemaURL string) ([]byte, error) {
	if !slugRe.MatchString(slug) {
		return nil, fmt.Errorf("invalid project slug %q: use lowercase letters, digits and dashes, not starting with a dash", slug)
	}
	var b bytes.Buffer
	if err := initTemplate.Execute(&b, struct{ Slug, SchemaURL string }{slug, schemaURL}); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

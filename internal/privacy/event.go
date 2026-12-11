// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package privacy

import (
	"encoding/json"
	"strings"

	"github.com/zone33hq/kissops/internal/domain"
)

// ShieldErrorEvent removes credentials from e in place. Ingest calls it after
// parsing and before grouping, so a pattern in a message, context line or
// frame path never reaches a group title, the store, the live tail or the
// archive.
//
// Strings (message, exception value, context lines, frame paths, URL,
// breadcrumb messages) go through ShieldString; a browser frame's path is the
// page URL, query string included. Vars, tags, extra, headers and breadcrumb
// data are maps checked by key name. The query string goes through
// ShieldQuery, cookies are replaced whole, and a string request body is read
// structurally through ShieldRaw when it is a whole JSON object or array,
// otherwise as a form-encoded body through ShieldQuery.
//
// User identity (id, email, username, IP) is deliberately left alone: it is
// personal data rather than a credential, and Lens pseudonymizes it for
// agents. Function names, modules and exception types are kept for grouping.
func ShieldErrorEvent(e *domain.ErrorEvent) {
	if e == nil {
		return
	}
	e.Message = ShieldString(e.Message)
	e.MessageTemplate = ShieldString(e.MessageTemplate)
	e.ExcValue = ShieldString(e.ExcValue)
	for i := range e.StackTrace {
		f := &e.StackTrace[i]
		f.Filename = ShieldString(f.Filename)
		f.AbsPath = ShieldString(f.AbsPath)
		f.ContextLine = ShieldString(f.ContextLine)
		f.PreContext = shieldLines(f.PreContext)
		f.PostContext = shieldLines(f.PostContext)
		f.Vars = ShieldMap(f.Vars)
	}
	e.Tags = ShieldStringMap(e.Tags)
	e.Extra = ShieldMap(e.Extra)
	if r := e.Request; r != nil {
		r.URL = ShieldString(r.URL)
		r.QueryString = ShieldQuery(r.QueryString)
		r.Headers = ShieldStringMap(r.Headers)
		if r.Cookies != "" {
			r.Cookies = Filtered
		}
		if body, ok := r.Data.(string); ok {
			if t := strings.TrimSpace(body); t != "" && (t[0] == '{' || t[0] == '[') && json.Valid([]byte(t)) {
				r.Data = string(ShieldRaw([]byte(body)))
			} else {
				r.Data = ShieldQuery(body)
			}
		} else {
			r.Data = ShieldValue(r.Data)
		}
	}
	for i := range e.Breadcrumbs {
		b := &e.Breadcrumbs[i]
		b.Message = ShieldString(b.Message)
		b.Data = ShieldMap(b.Data)
	}
}

func shieldLines(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = ShieldString(s)
	}
	return out
}

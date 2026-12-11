// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apptest

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/PuerkitoBio/goquery"
)

// Resp wraps one HTTP response captured through httptest, with assertion
// helpers journeys chain off the call that produced it.
type Resp struct {
	Code   int
	Body   string
	Header http.Header

	t *testing.T

	docOnce sync.Once
	doc     *goquery.Document
	docErr  error
}

// MustStatus fails the test unless the response has exactly code.
func (r *Resp) MustStatus(code int) *Resp {
	r.t.Helper()
	if r.Code != code {
		r.t.Fatalf("apptest: status = %d, want %d; body: %s", r.Code, code, truncateBody(r.Body))
	}
	return r
}

// MustOK fails the test unless the response is 200 or 204.
func (r *Resp) MustOK() *Resp {
	r.t.Helper()
	if r.Code != http.StatusOK && r.Code != http.StatusNoContent {
		r.t.Fatalf("apptest: status = %d, want 200 or 204; body: %s", r.Code, truncateBody(r.Body))
	}
	return r
}

// MustRedirect fails the test unless the response is 302 or 303.
func (r *Resp) MustRedirect() *Resp {
	r.t.Helper()
	if r.Code != http.StatusFound && r.Code != http.StatusSeeOther {
		r.t.Fatalf("apptest: status = %d, want 302 or 303; body: %s", r.Code, truncateBody(r.Body))
	}
	return r
}

// Contains fails the test unless the body contains every one of subs.
func (r *Resp) Contains(subs ...string) *Resp {
	r.t.Helper()
	for _, s := range subs {
		if !strings.Contains(r.Body, s) {
			r.t.Fatalf("apptest: body does not contain %q; body: %s", s, truncateBody(r.Body))
		}
	}
	return r
}

// NotContains fails the test if the body contains any one of subs.
func (r *Resp) NotContains(subs ...string) *Resp {
	r.t.Helper()
	for _, s := range subs {
		if strings.Contains(r.Body, s) {
			r.t.Fatalf("apptest: body unexpectedly contains %q; body: %s", s, truncateBody(r.Body))
		}
	}
	return r
}

// Select parses the body as HTML (once, cached) and returns the trimmed text
// of every element matching the CSS selector.
func (r *Resp) Select(css string) []string {
	r.t.Helper()
	doc := r.document()
	var out []string
	doc.Find(css).Each(func(_ int, s *goquery.Selection) {
		out = append(out, strings.TrimSpace(s.Text()))
	})
	return out
}

// Attr returns the named attribute of the first element matching css, or ""
// if there is no match or the attribute is absent.
func (r *Resp) Attr(css, attr string) string {
	r.t.Helper()
	v, _ := r.document().Find(css).First().Attr(attr)
	return v
}

// JSON decodes the body into into, failing the test on a parse error.
func (r *Resp) JSON(into any) {
	r.t.Helper()
	if err := json.Unmarshal([]byte(r.Body), into); err != nil {
		r.t.Fatalf("apptest: JSON decode: %v; body: %s", err, truncateBody(r.Body))
	}
}

// document lazily parses r.Body as HTML, caching the result (and any parse
// error) across repeated Select/Attr calls on the same Resp.
func (r *Resp) document() *goquery.Document {
	r.t.Helper()
	r.docOnce.Do(func() {
		r.doc, r.docErr = goquery.NewDocumentFromReader(strings.NewReader(r.Body))
	})
	if r.docErr != nil {
		r.t.Fatalf("apptest: parse HTML: %v", r.docErr)
	}
	return r.doc
}

func truncateBody(s string) string {
	const max = 500
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

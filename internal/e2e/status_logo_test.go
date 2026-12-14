// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package e2e_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/zone33hq/kissops/internal/apptest"
)

// The public status page's CSP allows images from itself and https only, so
// an http:// brand logo is refused when it is saved, not silently dropped by
// the browser later.
func TestStatusLogoMustBeHTTPS(t *testing.T) {
	a := apptest.New(t)
	s := a.Seed()
	path := "/projects/" + string(s.ProjectID) + "/status"
	a.Admin().Get(path).MustOK()
	a.Admin().PostForm(path, url.Values{"brand_logo_url": {"http://intranet/logo.png"}}).
		MustStatus(http.StatusBadRequest).Contains("https://")
	a.Admin().PostForm(path, url.Values{"brand_logo_url": {"https://example.com/logo.png"}}).MustRedirect()
}

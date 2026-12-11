// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package web

import "testing"

func TestAllTemplatesParse(t *testing.T) {
	tmpls, err := Templates()
	if err != nil {
		t.Fatalf("Templates() = %v", err)
	}
	for name := range Pages {
		if _, ok := tmpls[name]; !ok {
			t.Errorf("template %q registered in Pages but not in Templates()", name)
		}
	}
}

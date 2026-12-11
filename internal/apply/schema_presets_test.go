// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"flag"
	"os"
	"testing"
)

// updateSchema regenerates schema.json from renderSchema instead of failing
// on a diff: go test ./internal/apply -run TestSchema -update
var updateSchema = flag.Bool("update", false, "regenerate schema.json from renderSchema")

// schema.json lists every preset id so editors autocomplete them. The file is
// checked in; this test regenerates it in memory and fails with the diff.
func TestSchema_ListsPresets(t *testing.T) {
	want := renderSchema()
	got, _ := os.ReadFile("schema.json")
	if string(got) != string(want) {
		if *updateSchema {
			if err := os.WriteFile("schema.json", want, 0o644); err != nil {
				t.Fatalf("write schema.json: %v", err)
			}
			return
		}
		t.Fatalf("schema.json is stale; run: go test ./internal/apply -run TestSchema -update")
	}
}

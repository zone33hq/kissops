// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package grouping

import (
	"testing"

	"github.com/zone33hq/kissops/internal/domain"
)

func TestBundlePath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"https://shop.example/assets/index-3f2a1c.js", "assets/index-<h>.js"},
		{"https://shop.example/assets/index-BXk3s_lQ.js", "assets/index-<h>.js"},
		{"https://shop.example/static/js/main.4f3a2b1c.chunk.js", "static/js/main.<h>.chunk.js"},
		{"https://shop.example/app.js?v=12", "app.js"},
		{"https://shop.example/vendor-react.js", "vendor-react.js"},
		{"https://shop.example/page-404.js", "page-404.js"},
		{"http://localhost:5173/src/App.tsx", "src/App.tsx"},
		{"https://shop.example/", ""},
	}
	for _, c := range cases {
		if got := bundlePath(domain.StackFrame{Filename: c.in}); got != c.want {
			t.Errorf("bundlePath(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// abs_path carries the URL when filename is bare (the hand-made golden's shape).
	if got := bundlePath(domain.StackFrame{Filename: "app.9f8c2d.js", AbsPath: "https://shop.example/static/app.9f8c2d.js"}); got != "static/app.<h>.js" {
		t.Errorf("abs_path URL: got %q", got)
	}
}

func TestNormalize_BrowserFramesStableAcrossDeploys(t *testing.T) {
	deploy1 := mkEvent("TypeError", "Cannot read properties of undefined (reading 'items')", []domain.StackFrame{
		{Filename: "https://shop.example/assets/index-3f2a1c.js", Function: "t.render", Lineno: 1, Colno: 48213, InApp: true},
		{Filename: "https://shop.example/assets/checkout-9b8c7d.js", Function: "renderCart", Lineno: 1, Colno: 2201, InApp: true},
	})
	deploy2 := mkEvent("TypeError", "Cannot read properties of undefined (reading 'items')", []domain.StackFrame{
		{Filename: "https://shop.example/assets/index-Zq9m2xLa.js", Function: "n.render", Lineno: 1, Colno: 51002, InApp: true, ContextLine: "minified junk"},
		{Filename: "https://shop.example/assets/checkout-a1b2c3.js", Function: "h", Lineno: 1, Colno: 77, InApp: true},
	})
	if a, b := Normalize(deploy1), Normalize(deploy2); string(a) != string(b) {
		t.Fatalf("browser frames must key on the bundle path only:\n a=%q\n b=%q", a, b)
	}
	// A different page still splits.
	other := mkEvent("TypeError", "Cannot read properties of undefined (reading 'items')", []domain.StackFrame{
		{Filename: "https://shop.example/assets/account-3f2a1c.js", Function: "t.render", InApp: true},
	})
	if string(Normalize(deploy1)) == string(Normalize(other)) {
		t.Fatal("different bundle paths must not collapse")
	}
	// Backend frames are untouched by the rule.
	py := mkEvent("E", "x", []domain.StackFrame{{Function: "f", Filename: "shop/views.py", ContextLine: "raise E"}})
	if got := string(Normalize(py)); got != "exc=e\nmsg=x\nf[0]=|shop/views.py|f|raise E\n" {
		t.Fatalf("backend normalization changed: %q", got)
	}
	if got := Culprit(deploy2); got != "assets/checkout-<h>.js" {
		t.Fatalf("browser culprit must be the bundle path without the minified function: %q", got)
	}
}

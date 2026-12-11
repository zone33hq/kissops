// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package report

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

func parseFuncBody(t *testing.T, src string) *ast.FuncDecl {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "test.go", src, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, decl := range f.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok {
			return fn
		}
	}
	t.Fatal("no function found")
	return nil
}

func TestCountSLOC(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want int
	}{
		{
			name: "simple function",
			src:  "package p\nfunc f() {\n\tx := 1\n\t_ = x\n}\n",
			want: 5,
		},
		{
			name: "blank lines ignored",
			src:  "package p\n\nfunc f() {\n\n\tx := 1\n\n}\n",
			want: 4,
		},
		{
			name: "line comments ignored",
			src:  "package p\n// a comment\nfunc f() {}\n",
			want: 2,
		},
		{
			name: "block comment ignored",
			src:  "package p\n/*\nmultiline\ncomment\n*/\nfunc f() {}\n",
			want: 2,
		},
		{
			name: "inline comment counts as code",
			src:  "package p\nfunc f() { // inline\n}\n",
			want: 3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "test.go", tt.src, parser.ParseComments)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			got := countSLOC(fset, []byte(tt.src), f)
			if got != tt.want {
				t.Errorf("countSLOC = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestCyclomaticComplexity(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want int
	}{
		{
			name: "empty function",
			src:  "package p\nfunc f() {}",
			want: 1,
		},
		{
			name: "single if",
			src:  "package p\nfunc f(x bool) { if x {} }",
			want: 2,
		},
		{
			name: "if with else",
			src:  "package p\nfunc f(x bool) { if x {} else {} }",
			want: 2, // else doesn't add
		},
		{
			name: "for and if",
			src:  "package p\nfunc f(x bool) { for i := 0; i < 10; i++ { if x {} } }",
			want: 3,
		},
		{
			name: "switch with 3 cases",
			src:  "package p\nfunc f(x int) { switch x { case 1: case 2: case 3: default: } }",
			want: 4,
		},
		{
			name: "logical operators",
			src:  "package p\nfunc f(a, b, c bool) { if a && b || c {} }",
			want: 4, // 1 base + 1 if + 1 && + 1 ||
		},
		{
			name: "range loop",
			src:  "package p\nfunc f(s []int) { for range s {} }",
			want: 2,
		},
		{
			name: "select with cases",
			src:  "package p\nfunc f(c chan int) { select { case <-c: default: } }",
			want: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := parseFuncBody(t, tt.src)
			got := CyclomaticComplexity(fn)
			if got != tt.want {
				t.Errorf("CyclomaticComplexity = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestCognitiveComplexity(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want int
	}{
		{
			name: "empty function",
			src:  "package p\nfunc f() {}",
			want: 0,
		},
		{
			name: "single if",
			src:  "package p\nfunc f(x bool) { if x {} }",
			want: 1, // +1 base, depth 0
		},
		{
			name: "nested if",
			src:  "package p\nfunc f(x bool) { if x { if x {} } }",
			want: 3, // outer: +1, inner: +1 base + 1 nesting
		},
		{
			name: "if else",
			src:  "package p\nfunc f(x bool) { if x {} else {} }",
			want: 2, // +1 if + 1 else
		},
		{
			name: "for with nested if",
			src:  "package p\nfunc f(x bool) { for i := 0; i < 10; i++ { if x {} } }",
			want: 3, // for: +1, if: +1 base + 1 nesting
		},
		{
			name: "logical operators",
			src:  "package p\nfunc f(a, b bool) { if a && b {} }",
			want: 2, // +1 if + 1 &&
		},
		{
			name: "deeply nested",
			src:  "package p\nfunc f(x bool) { if x { for i := 0; i < 1; i++ { if x {} } } }",
			want: 6, // if@d0: 1+0=1, for@d1: 1+1=2, if@d2: 1+2=3 => 6
		},
		{
			name: "closure",
			src:  "package p\nfunc f() { _ = func() {} }",
			want: 1, // closure at depth 0: +1+0
		},
		{
			name: "recursion",
			src:  "package p\nfunc f() { f() }",
			want: 1, // +1 for recursion
		},
		{
			name: "labeled break",
			src:  "package p\nfunc f() {\nouter:\n\tfor {\n\t\tbreak outer\n\t}\n}",
			want: 2, // for: +1, labeled break: +1
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := parseFuncBody(t, tt.src)
			got := CognitiveComplexity(fn)
			if got != tt.want {
				t.Errorf("CognitiveComplexity = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestFuncName(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "plain function",
			src:  "package p\nfunc hello() {}",
			want: "hello",
		},
		{
			name: "pointer receiver",
			src:  "package p\ntype T struct{}\nfunc (t *T) method() {}",
			want: "(*T).method",
		},
		{
			name: "value receiver",
			src:  "package p\ntype T struct{}\nfunc (t T) method() {}",
			want: "T.method",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "test.go", tt.src, 0)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok {
					continue
				}
				got := funcName(fn)
				if got != tt.want {
					t.Errorf("funcName = %q, want %q", got, tt.want)
				}
			}
		})
	}
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package report

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// PackageStats holds SLOC metrics for a single package.
type PackageStats struct {
	Path  string
	Files int
	SLOC  int
}

// FuncStats holds complexity metrics for a single function.
type FuncStats struct {
	Package    string
	File       string
	Name       string
	Line       int
	SLOC       int
	Cyclomatic int
	Cognitive  int
}

// Report holds the full analysis results.
type Report struct {
	TotalSLOC   int
	TestSLOC    int
	TotalFiles  int
	TestFiles   int
	Packages    []PackageStats
	Functions   []FuncStats
	CycloThresh int
	CogniThresh int
}

// Analyze walks rootDir, parses all non-test Go files, and computes metrics.
func Analyze(rootDir string, cycloThresh, cogniThresh int) (*Report, error) {
	rootDir, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}

	rpt := &Report{
		CycloThresh: cycloThresh,
		CogniThresh: cogniThresh,
	}

	pkgSLOC := make(map[string]int)
	pkgFiles := make(map[string]int)

	err = filepath.Walk(rootDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			base := info.Name()
			if base == "vendor" || base == "testdata" || strings.HasPrefix(base, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(info.Name(), ".go") {
			return nil
		}

		rel, _ := filepath.Rel(rootDir, path)
		pkg := filepath.Dir(rel)
		isTest := strings.HasSuffix(info.Name(), "_test.go")

		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, src, parser.ParseComments)
		if err != nil {
			return err
		}

		sloc := countSLOC(fset, src, f)

		if isTest {
			rpt.TestSLOC += sloc
			rpt.TestFiles++
			return nil
		}

		rpt.TotalSLOC += sloc
		rpt.TotalFiles++
		pkgSLOC[pkg] += sloc
		pkgFiles[pkg]++

		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			fnStart := fset.Position(fn.Pos()).Line
			fnEnd := fset.Position(fn.End()).Line
			rpt.Functions = append(rpt.Functions, FuncStats{
				Package:    pkg,
				File:       info.Name(),
				Name:       funcName(fn),
				Line:       fnStart,
				SLOC:       fnEnd - fnStart + 1,
				Cyclomatic: CyclomaticComplexity(fn),
				Cognitive:  CognitiveComplexity(fn),
			})
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	for pkg, sloc := range pkgSLOC {
		rpt.Packages = append(rpt.Packages, PackageStats{
			Path:  pkg,
			Files: pkgFiles[pkg],
			SLOC:  sloc,
		})
	}
	sort.Slice(rpt.Packages, func(i, j int) bool {
		return rpt.Packages[i].SLOC > rpt.Packages[j].SLOC
	})

	return rpt, nil
}

// countSLOC returns the number of non-blank, non-comment-only lines.
func countSLOC(fset *token.FileSet, src []byte, f *ast.File) int {
	lines := strings.Split(string(src), "\n")
	total := len(lines)
	if total > 0 && lines[total-1] == "" {
		total--
	}

	// Build a set of lines that are entirely comments (no code).
	commentOnly := make(map[int]bool)
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			startPos := fset.Position(c.Pos())
			endPos := fset.Position(c.End())

			if strings.HasPrefix(c.Text, "//") {
				// Single-line comment: comment-only if nothing before the //
				before := lines[startPos.Line-1][:startPos.Column-1]
				if strings.TrimSpace(before) == "" {
					commentOnly[startPos.Line] = true
				}
			} else {
				// Block comment /* ... */
				// Start line: comment-only if nothing meaningful before /*
				before := lines[startPos.Line-1][:startPos.Column-1]
				startEmpty := strings.TrimSpace(before) == ""

				if startPos.Line == endPos.Line {
					// Single-line block comment
					after := lines[endPos.Line-1][endPos.Column-1:]
					if startEmpty && strings.TrimSpace(after) == "" {
						commentOnly[startPos.Line] = true
					}
				} else {
					if startEmpty {
						commentOnly[startPos.Line] = true
					}
					// Middle lines are always comment-only.
					for l := startPos.Line + 1; l < endPos.Line; l++ {
						commentOnly[l] = true
					}
					// End line: comment-only if nothing meaningful after */
					after := lines[endPos.Line-1][endPos.Column-1:]
					if strings.TrimSpace(after) == "" {
						commentOnly[endPos.Line] = true
					}
				}
			}
		}
	}

	sloc := 0
	for i := 0; i < total; i++ {
		if strings.TrimSpace(lines[i]) == "" {
			continue
		}
		if commentOnly[i+1] {
			continue
		}
		sloc++
	}
	return sloc
}

// funcName returns the display name for a function declaration.
func funcName(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name
	}
	recv := fn.Recv.List[0].Type
	switch t := recv.(type) {
	case *ast.StarExpr:
		if id, ok := t.X.(*ast.Ident); ok {
			return "(*" + id.Name + ")." + fn.Name.Name
		}
	case *ast.Ident:
		return t.Name + "." + fn.Name.Name
	}
	return fn.Name.Name
}

// CyclomaticComplexity computes McCabe's cyclomatic complexity for a function.
func CyclomaticComplexity(fn *ast.FuncDecl) int {
	if fn.Body == nil {
		return 1
	}
	complexity := 1
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.IfStmt:
			complexity++
		case *ast.ForStmt:
			complexity++
		case *ast.RangeStmt:
			complexity++
		case *ast.CaseClause:
			if n.List != nil { // non-default
				complexity++
			}
		case *ast.CommClause:
			if n.Comm != nil { // non-default
				complexity++
			}
		case *ast.BinaryExpr:
			if n.Op == token.LAND || n.Op == token.LOR {
				complexity++
			}
		}
		return true
	})
	return complexity
}

// CognitiveComplexity computes a cognitive/mental load score for a function.
// It penalizes nesting depth, boolean operators, and flow-breaking statements.
func CognitiveComplexity(fn *ast.FuncDecl) int {
	if fn.Body == nil {
		return 0
	}
	w := &cogWalker{funcName: fn.Name.Name}
	w.walkBlock(fn.Body, 0)
	return w.score
}

type cogWalker struct {
	funcName string
	score    int
}

func (w *cogWalker) walkBlock(block *ast.BlockStmt, depth int) {
	if block == nil {
		return
	}
	for _, stmt := range block.List {
		w.walkStmt(stmt, depth)
	}
}

func (w *cogWalker) walkStmt(stmt ast.Stmt, depth int) {
	switch s := stmt.(type) {
	case *ast.IfStmt:
		w.score += 1 + depth // base + nesting
		if s.Init != nil {
			w.walkStmt(s.Init, depth)
		}
		w.walkExpr(s.Cond, depth)
		w.walkBlock(s.Body, depth+1)
		if s.Else != nil {
			w.score++ // else branch
			switch e := s.Else.(type) {
			case *ast.BlockStmt:
				w.walkBlock(e, depth+1)
			case *ast.IfStmt:
				// else-if: don't add nesting, treat as continuation
				w.score += depth // nesting for the else-if
				if e.Init != nil {
					w.walkStmt(e.Init, depth)
				}
				w.walkExpr(e.Cond, depth)
				w.walkBlock(e.Body, depth+1)
				if e.Else != nil {
					w.walkStmt(e.Else, depth)
				}
			}
		}

	case *ast.ForStmt:
		w.score += 1 + depth
		w.walkExpr(s.Cond, depth)
		w.walkBlock(s.Body, depth+1)

	case *ast.RangeStmt:
		w.score += 1 + depth
		w.walkBlock(s.Body, depth+1)

	case *ast.SwitchStmt:
		w.score += 1 + depth
		w.walkBlock(s.Body, depth+1)

	case *ast.TypeSwitchStmt:
		w.score += 1 + depth
		w.walkBlock(s.Body, depth+1)

	case *ast.SelectStmt:
		w.score += 1 + depth
		w.walkBlock(s.Body, depth+1)

	case *ast.CaseClause:
		for _, expr := range s.List {
			w.walkExpr(expr, depth)
		}
		for _, bodyStmt := range s.Body {
			w.walkStmt(bodyStmt, depth)
		}

	case *ast.CommClause:
		for _, bodyStmt := range s.Body {
			w.walkStmt(bodyStmt, depth)
		}

	case *ast.BranchStmt:
		if s.Label != nil {
			w.score++ // labeled break/continue/goto
		}

	case *ast.BlockStmt:
		w.walkBlock(s, depth)

	case *ast.ExprStmt:
		w.walkExpr(s.X, depth)

	case *ast.AssignStmt:
		for _, rhs := range s.Rhs {
			w.walkExpr(rhs, depth)
		}

	case *ast.ReturnStmt:
		for _, r := range s.Results {
			w.walkExpr(r, depth)
		}

	case *ast.DeclStmt:
		// nothing

	case *ast.DeferStmt:
		w.walkExpr(s.Call.Fun, depth)
		for _, arg := range s.Call.Args {
			w.walkExpr(arg, depth)
		}

	case *ast.GoStmt:
		w.walkExpr(s.Call.Fun, depth)
		for _, arg := range s.Call.Args {
			w.walkExpr(arg, depth)
		}

	case *ast.SendStmt:
		w.walkExpr(s.Value, depth)

	case *ast.LabeledStmt:
		w.walkStmt(s.Stmt, depth)

	case *ast.IncDecStmt:
		// nothing
	}
}

func (w *cogWalker) walkExpr(expr ast.Expr, depth int) {
	if expr == nil {
		return
	}
	switch e := expr.(type) {
	case *ast.BinaryExpr:
		if e.Op == token.LAND || e.Op == token.LOR {
			w.score++
		}
		w.walkExpr(e.X, depth)
		w.walkExpr(e.Y, depth)

	case *ast.FuncLit:
		w.score += 1 + depth // closure = increment + nesting
		w.walkBlock(e.Body, depth+1)

	case *ast.CallExpr:
		// Check for recursion.
		if ident, ok := e.Fun.(*ast.Ident); ok && ident.Name == w.funcName {
			w.score++
		}
		for _, arg := range e.Args {
			w.walkExpr(arg, depth)
		}
		w.walkExpr(e.Fun, depth)

	case *ast.UnaryExpr:
		w.walkExpr(e.X, depth)

	case *ast.ParenExpr:
		w.walkExpr(e.X, depth)

	case *ast.CompositeLit:
		for _, elt := range e.Elts {
			w.walkExpr(elt, depth)
		}

	case *ast.KeyValueExpr:
		w.walkExpr(e.Value, depth)

	case *ast.SliceExpr:
		w.walkExpr(e.X, depth)

	case *ast.IndexExpr:
		w.walkExpr(e.X, depth)

	case *ast.TypeAssertExpr:
		w.walkExpr(e.X, depth)

	case *ast.SelectorExpr:
		w.walkExpr(e.X, depth)

	case *ast.StarExpr:
		w.walkExpr(e.X, depth)
	}
}

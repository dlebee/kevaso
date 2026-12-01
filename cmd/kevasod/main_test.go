package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"testing"
)

// Every flag kevasod's usage names is one it defines (the usage once showed --address, which
// kevasod never had).
func TestUsageNamesOnlyFlagsKevasodHas(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	defined := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		// a flag compared by hand: a != "--new-recovery-key"
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			if s, err := strconv.Unquote(lit.Value); err == nil && regexp.MustCompile(`^--[a-z0-9-]+$`).MatchString(s) {
				defined[s[2:]] = true
			}
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		// fs.String("name", …), fs.StringVar(&x, "name", …), fs.Var(&x, "name", …)
		for _, a := range call.Args[:min(2, len(call.Args))] {
			if lit, ok := a.(*ast.BasicLit); ok && lit.Kind == token.STRING && sel.Sel.Name != "Fprintln" {
				if s, err := strconv.Unquote(lit.Value); err == nil {
					defined[s] = true
				}
			}
		}
		return true
	})
	for _, m := range regexp.MustCompile(`--([a-z0-9-]+)`).FindAllStringSubmatch(usageText, -1) {
		if !defined[m[1]] {
			t.Errorf("the usage names --%s, which kevasod doesn't define", m[1])
		}
	}
	if !defined["internal-ip"] || len(defined) < 20 {
		t.Fatalf("found only %d flags: the test no longer reads them", len(defined))
	}
}

package lintyrant

import (
	"fmt"
	"go/ast"
	"go/scanner"
	"go/token"
	"strings"
)

// Compare complete Go token streams rather than line hashes. Keep identifiers,
// literals and semicolons so near-matches do not masquerade as exact copies.
func bodyKey(body []byte, minTokens int) string {
	var s scanner.Scanner
	s.Init(token.NewFileSet().AddFile("body", -1, len(body)), body, nil, 0)
	var b strings.Builder
	for n := 0; ; n++ {
		_, tok, lit := s.Scan()
		if tok == token.EOF {
			if n < minTokens {
				return ""
			}
			return b.String()
		}
		if tok == token.SEMICOLON {
			lit = ""
		}
		fmt.Fprintf(&b, "%d:%q;", tok, lit)
	}
}

func (w *workspace) duplicates(limit int) []Diagnostic {
	groups := map[string][]Diagnostic{}
	seen := map[string]bool{}
	for _, p := range w.pkgs {
		for _, file := range p.Syntax {
			src := p.Fset.File(file.Pos())
			name := src.Name()
			f, ok := w.files[name]
			if !ok || seen[name] {
				continue
			}
			seen[name] = true
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				key := bodyKey(f.src[src.Offset(fn.Body.Pos()):src.Offset(fn.Body.End())], limit)
				if key == "" {
					continue
				}
				pos := src.PositionFor(fn.Name.Pos(), false)
				groups[key] = append(groups[key], Diagnostic{"duplicate", relative(w.root, name), pos.Line, pos.Column, fn.Name.Name})
			}
		}
	}
	var out []Diagnostic
	for _, g := range groups {
		if len(g) < 2 {
			continue
		}
		g = ordered(g)
		for _, d := range g[1:] {
			d.Message = fmt.Sprintf("%s repeats %s at %s:%d", d.Message, g[0].Message, g[0].File, g[0].Line)
			out = append(out, d)
		}
	}
	return out
}

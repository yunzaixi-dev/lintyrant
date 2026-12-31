package lintyrant

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/tools/go/analysis"
)

func project(t *testing.T, source string) string {
	t.Helper()
	dir := t.TempDir()
	put(t, dir, "go.mod", "module example.org/demo\n\ngo 1.26.0\n")
	put(t, dir, "a.go", source)
	return dir
}

func put(t *testing.T, dir, name, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestGraph(t *testing.T) {
	dir := project(t, "package demo\n\nfunc F() {}\n")
	runs := 0
	shared := &analysis.Analyzer{Name: "shared", Doc: "count once", Run: func(p *analysis.Pass) (any, error) { runs++; return nil, nil }}
	rule := func(name string) *analysis.Analyzer {
		return &analysis.Analyzer{Name: name, Doc: "test dedup", Requires: []*analysis.Analyzer{shared}, Run: func(p *analysis.Pass) (any, error) {
			for range 2 {
				p.Reportf(p.Files[0].Name.Pos(), "demo")
			}
			return nil, nil
		}}
	}
	c := Config{Dir: dir, Patterns: []string{"./..."}, Analyzers: []*analysis.Analyzer{rule("z"), rule("a")}}
	w, err := load(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := w.analyze(c.Analyzers)
	if err != nil {
		t.Fatal(err)
	}
	if runs != 1 || len(ds) != 2 || ds[0] != (Diagnostic{"a", "a.go", 1, 9, "demo"}) || ds[1].Rule != "z" {
		t.Fatalf("runs=%d diagnostics=%+v", runs, ds)
	}
}

func TestTagsTestsAndSnapshot(t *testing.T) {
	dir := project(t, "package demo\n")
	put(t, dir, "tagged.go", "//go:build special\n\npackage demo\n")
	put(t, dir, "a_test.go", "package demo\n")
	c := Config{Dir: dir, Patterns: []string{"."}, Tests: true, Tags: []string{"special"}}
	w, err := load(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range w.pkgs {
		if p.PkgPath == "example.org/demo.test" {
			t.Fatal("synthetic test main included")
		}
	}
	put(t, dir, "a.go", "package edited\n")
	if len(w.files) != 3 || string(w.files[filepath.Join(dir, "a.go")].src) != "package demo\n" {
		t.Fatalf("unexpected snapshot of %d files", len(w.files))
	}
}

func TestFailureIsNotClean(t *testing.T) {
	dir := project(t, "package demo\n")
	c := Config{Dir: dir, Patterns: []string{"."}}
	w, err := load(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	bad := &analysis.Analyzer{Name: "broken", Doc: "failure", Run: func(*analysis.Pass) (any, error) { return nil, os.ErrInvalid }}
	if _, err := w.analyze([]*analysis.Analyzer{bad}); err == nil {
		t.Fatal("failed analysis went unreported")
	}
	if _, err := w.analyze([]*analysis.Analyzer{bad, bad}); err == nil {
		t.Fatal("duplicate rule accepted")
	}
	put(t, dir, "a.go", "package demo\nvar _ = missing\n")
	if _, err := load(t.Context(), c); err == nil {
		t.Fatal("bad package accepted")
	}
}

func TestInvalidSelection(t *testing.T) {
	for _, c := range []Config{{Patterns: []string{"-exec=x"}}, {Patterns: []string{""}}, {Tags: []string{"-x"}}, {Analyzers: []*analysis.Analyzer{nil}}, {Analyzers: []*analysis.Analyzer{}}, {Database: "file:///no"}} {
		if err := c.prepare(); err == nil {
			t.Errorf("accepted: %+v", c)
		}
	}
	var c Config
	if err := c.prepare(); err != nil || !filepath.IsAbs(c.Dir) || len(c.Analyzers) == 0 || len(c.Patterns) != 1 || c.Patterns[0] != "./..." {
		t.Fatalf("defaults: %+v %v", c, err)
	}
}

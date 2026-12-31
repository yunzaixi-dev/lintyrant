package lintyrant

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"go.uber.org/nilaway"
	"golang.org/x/tools/go/analysis"
)

func TestCacheTracksImportedSource(t *testing.T) {
	dir := project(t, "package demo\n\nimport _ \"example.org/demo/dep\"\n")
	if err := os.Mkdir(filepath.Join(dir, "dep"), 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, dir, "dep/d.go", "package dep\n\nconst X = 1\n")
	count := 0
	a := &analysis.Analyzer{Name: "count", Doc: "count calls", Run: func(p *analysis.Pass) (any, error) { count++; p.Reportf(p.Files[0].Pos(), "message"); return nil, nil }}
	c := Config{Dir: dir, Patterns: []string{"."}, ReadOnly: true, Analyzers: []*analysis.Analyzer{a}, Cache: new(Cache), PolicyKey: "test:v1"}
	check := func(n int) {
		t.Helper()
		r, err := Check(t.Context(), c)
		if err != nil || count != n || len(r.Diagnostics) != 1 || r.Diagnostics[0].Message != "message" {
			t.Fatalf("%d calls %+v %v", count, r, err)
		}
		r.Diagnostics[0].Message = "caller changed"
	}
	check(1)
	check(1)
	put(t, dir, "dep/d.go", "package dep\n\nconst X = 2\n")
	check(2)
	c.Tags = []string{"extra"}
	check(3)
	c.PolicyKey = "test:v2"
	check(4)
	c.PolicyKey = ""
	check(5)
	check(6)
}

func TestCacheWithStrictAndTests(t *testing.T) {
	dir := project(t, "package demo\n\nimport \"fmt\"\n\nfunc F() { fmt.Printf(\"%d\", \"no\") }\n")
	put(t, dir, "a_test.go", "package demo\n")
	c := Config{Dir: dir, Tests: true, ReadOnly: true, Cache: new(Cache), PolicyKey: "v1"}
	for range 2 {
		r, err := Check(t.Context(), c)
		if err != nil || r.ExitCode() != 1 || len(r.Diagnostics) < 2 {
			t.Fatalf("%+v %v", r, err)
		}
	}
}

func TestCacheNilAwayWorkspaceScope(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("GOWORK", filepath.Join(dir, "go.work"))
	t.Setenv("GOPROXY", "off")
	put(t, dir, "go.work", "go 1.26.0\n\nuse (\n\t./a\n\t./b\n)\n")
	for _, mod := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(dir, mod), 0o700); err != nil {
			t.Fatal(err)
		}
		put(t, dir, mod+"/go.mod", "module example.org/"+mod+"\n\ngo 1.26.0\n")
	}
	put(t, dir, "b/b.go", "package b\n\nfunc Pointer() *int { return nil }\n")
	put(t, dir, "a/a.go", "package a\n\nimport \"example.org/b\"\n\nfunc F() *int { return b.Pointer() }\n")
	c := Config{Dir: dir, Patterns: []string{"./a", "./b"}, ReadOnly: true, Analyzers: []*analysis.Analyzer{nilaway.Analyzer}, Cache: new(Cache), PolicyKey: "v1"}
	check := func(c Config) []Diagnostic {
		t.Helper()
		r, err := Check(t.Context(), c)
		if err != nil {
			t.Fatal(err)
		}
		return r.Diagnostics
	}
	check(c)
	put(t, dir, "a/a.go", "package a\n\nimport \"example.org/b\"\n\nfunc F() int { return *b.Pointer() }\n")
	cold := c
	cold.Cache = nil
	want := check(cold)
	if len(want) != 1 || want[0].Rule != "nilaway" || want[0].File != "a/a.go" {
		t.Fatalf("missing cross-module finding: %+v", want)
	}
	if got := check(c); !slices.Equal(got, want) {
		t.Errorf("partial hit: %+v, cold: %+v", got, want)
	}
	// Selecting only a changes the scope even though neither file changed.
	c.Patterns = []string{"./a"}
	cold.Patterns = c.Patterns
	if got, want := check(c), check(cold); !slices.Equal(got, want) {
		t.Errorf("changed scope: %+v, cold: %+v", got, want)
	}
}

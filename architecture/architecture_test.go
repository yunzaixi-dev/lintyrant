package architecture

import (
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
)

func check(t *testing.T, a *analysis.Analyzer, files map[string]string, patterns ...string) {
	t.Helper()
	dir, cleanup, err := analysistest.WriteFiles(files)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cleanup)
	analysistest.Run(t, dir, a, patterns...)
}

func TestForbidImport(t *testing.T) {
	check(t, ForbidImport("example.org/db"), map[string]string{
		"example.org/db/db.go":      "package db",
		"example.org/db/sql/sql.go": "package sql",
		"example.org/dbx/dbx.go":    "package dbx",
		"app/app.go": `package app
import (
    _ "example.org/db" // want "forbidden import.*example.org/db"
    _ "example.org/db/sql" // want "forbidden import.*example.org/db/sql"
    _ "example.org/dbx"
)`,
	}, "app")
}

func TestForbidDependency(t *testing.T) {
	check(t, ForbidDependency("app/core", "app/db"), map[string]string{
		"app/db/db.go":         "package db",
		"app/db/sql/sql.go":    "package sql",
		"app/dbx/dbx.go":       "package dbx",
		"app/bridge/bridge.go": `package bridge; import _ "app/db"`,
		"app/corex/x.go":       `package corex; import _ "app/db"`,
		"app/core/core.go": `package core
import _ "app/db" // want "forbidden dependency.*app/core.*app/db"`,
		"app/core/sub/sub.go": `package sub
import (
    _ "app/db/sql" // want "forbidden dependency.*app/core/sub.*app/db/sql"
    _ "app/dbx"
    _ "app/bridge"
)`,
	}, "app/...")
}

func TestForbidAPI(t *testing.T) {
	check(t, ForbidAPI("app/lib", "Bad"), map[string]string{
		"app/lib/lib.go": `package lib
func Bad() {}
type T struct{}
func (T) Bad() {}
func local(Bad int) int { return Bad }`,
		"app/lib/sub/sub.go": `package sub; func Bad() {}`,
		"app/client/a.go": `package client
import (
    renamed "app/lib"
    "app/lib/sub"
)
var _ = renamed.Bad // want "forbidden API.*app/lib.Bad"
type Alias = renamed.T
func client() {
    Alias{}.Bad() // want "forbidden API.*app/lib.Bad"
    renamed.Bad() // want "forbidden API.*app/lib.Bad"
    sub.Bad()
    renamed := struct{Bad int}{}
    _ = renamed.Bad
}`,
		"app/client/b.go": `package client
import . "app/lib"
func dot() { Bad() } // want "forbidden API.*app/lib.Bad"`,
	}, "app/...")
}

func TestFunctionLines(t *testing.T) {
	check(t, FunctionLines(3), map[string]string{"app/main.go": `package app
type T int
func (T) long() { // want "long.*4 lines.*3"
    // comment

}
func short() {
    return
}`}, "app")
}

func TestFileLines(t *testing.T) {
	check(t, FileLines(3), map[string]string{
		"app/long.go": `// Header
package app // want "file.*4 lines.*3"

// Footer
`,
		"app/short.go": "package app\n\n// Footer",
	}, "app")
}

func TestCognitive(t *testing.T) {
	check(t, Cognitive(2), map[string]string{"app/main.go": `package app
func nested(x int) { // want "nested.*cognitive complexity 3.*2"
    if x > 0 { if x > 1 { return } }
}
func flat(x int) {
    if x < 0 { return }
    if x > 1 { return }
}`}, "app")
}

func TestAnalyzerNames(t *testing.T) {
	rules := []*analysis.Analyzer{
		ForbidImport("a.b"), ForbidImport("a/b"), ForbidImport("a_b"),
		ForbidDependency("a", "b/c"), ForbidDependency("a/b", "c"),
		ForbidAPI("a", "Bad"), ForbidAPI("a", "Other"), ForbidAPI("b", "Bad"),
		FunctionLines(1), FunctionLines(2), FileLines(1), FileLines(2), Cognitive(1), Cognitive(2),
	}
	if err := analysis.Validate(rules); err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for _, a := range rules {
		if seen[a.Name] {
			t.Errorf("duplicate analyzer name: %s", a.Name)
		}
		seen[a.Name] = true
	}
	if rules[0].Name != ForbidImport("a.b").Name {
		t.Error("unstable analyzer name")
	}
}

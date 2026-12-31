package boundary_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yunzaixi-dev/lintyrant/boundary"
)

func fixture(t *testing.T) boundary.Config {
	t.Helper()
	t.Setenv("GOWORK", "off")
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOFLAGS", "-mod=readonly")
	dir := t.TempDir()
	for file, src := range map[string]string{
		"go.mod":               "module example.org/m\n\ngo 1.26.0\n",
		"app/app.go":           `package app; import _ "example.org/m/lib"`,
		"lib/lib.go":           `package lib; import _ "example.org/m/core"`,
		"core/core.go":         `package core`,
		"app/control.go":       "//go:build control\n\npackage app; import _ \"io\"",
		"app/app_test.go":      `package app; import _ "fmt"`,
		"app/external_test.go": `package app_test; import _ "os"`,
	} {
		path := filepath.Join(dir, file)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return boundary.Config{Dir: dir, Patterns: []string{"./app"}, Allow: func(from, to string) bool { return false }}
}

func TestDirect(t *testing.T) {
	cfg := fixture(t)
	err := boundary.Check(t.Context(), cfg)
	if err == nil || err.Error() != "example.org/m/app -> example.org/m/lib" {
		t.Fatalf("want only the direct production import, got %v", err)
	}
	cfg.Allow = func(from, to string) bool { return true }
	if err := boundary.Check(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
}

func TestTagSetsAndWhiteBoxOnly(t *testing.T) {
	cfg := fixture(t)
	cfg.Allow = func(_, to string) bool { return to == "example.org/m/lib" }
	cfg.TestImports = true
	cfg.TagSets = []string{"", "control"}
	err := boundary.Check(t.Context(), cfg)
	const want = `tags="": example.org/m/app -> fmt
tags="control": example.org/m/app -> io
example.org/m/app -> fmt`
	if err == nil || err.Error() != want {
		t.Fatalf("expected white-box but not external imports per tag, got %v", err)
	}
}

func TestTransitive(t *testing.T) {
	cfg := fixture(t)
	cfg.Transitive = true
	cfg.Allow = func(_, to string) bool { return to == "example.org/m/lib" }
	err := boundary.Check(t.Context(), cfg)
	if err == nil || err.Error() != "example.org/m/app -> example.org/m/core" {
		t.Fatalf("want indirect dependency attributed to the requested package, got %v", err)
	}
}

func TestListFailure(t *testing.T) {
	cfg := fixture(t)
	cfg.Patterns = []string{"./missing"}
	err := boundary.Check(t.Context(), cfg)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("expected go list exit error with stderr, got %v", err)
	}
}

func TestEmptySelection(t *testing.T) {
	cfg := fixture(t)
	if err := os.Mkdir(filepath.Join(cfg.Dir, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.Patterns = []string{"./empty/..."}
	if err := boundary.Check(t.Context(), cfg); err == nil {
		t.Fatal("an unmatched pattern should not pass a boundary check")
	}
}

func TestMissingPolicy(t *testing.T) {
	cfg := fixture(t)
	cfg.Allow = nil
	if err := boundary.Check(t.Context(), cfg); err == nil {
		t.Fatal("missing policy should not pass a boundary check")
	}
}

func TestWithin(t *testing.T) {
	if !boundary.Within("a/b", "a/b") || !boundary.Within("a/b/c", "a/b") || boundary.Within("a/bc", "a/b") {
		t.Fatal("expected an exact package path or descendant only")
	}
}

func TestLocal(t *testing.T) {
	permit := boundary.Local("example.org/m", func(from, to string) bool {
		return boundary.Under(from, "api", "web") && !boundary.Under(to, "db", "internal/secrets")
	})
	if !permit("example.org/m/api/handler", "example.org/m/dbx") || !permit("example.org/m/core", "example.org/m2/db") || permit("example.org/m/web", "example.org/m/internal/secrets/data") || permit("example.org/m/web2", "example.org/m/pkg") {
		t.Fatal("policy must receive module-relative paths without matching siblings")
	}
}

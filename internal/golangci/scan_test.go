package golangci

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, input := range []string{`{`, `null`, `{}`, `{"Issues":null}`, `{"Issues": [{}]}`, `{"Issues":[],"Report":{"Error":"failed"}}`} {
		if _, err := decode([]byte(input), nil); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
	got, err := decode([]byte(`{"Issues":[{"FromLinter":"unused","Text":"unused func","Pos":{"Filename":"x.go","Line":4,"Column":6}}]}`), nil)
	if err != nil || len(got) != 1 || got[0] != (Finding{"unused", "unused func", "x.go", 4, 6}) {
		t.Fatalf("%+v, %v", got, err)
	}
}

func TestTamperAndCancellation(t *testing.T) {
	platform := runtime.GOOS + "-" + runtime.GOARCH
	pin, ok := platforms[platform]
	if !ok {
		t.Skip("no binary pinned for this platform")
	}
	root := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", root)
	t.Setenv("HOME", root)
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	name := "golangci-lint-" + version + "-" + platform
	path := filepath.Join(cache, "lintyrant", name, "golangci-lint")
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err = install(strings.NewReader("invalid"), path, name, pin); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("bad archive: %v", err)
	}
	if _, err = os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("published bad archive: %v", err)
	}
	if err = os.WriteFile(path, []byte("invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = executable(t.Context()); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("corrupted cache: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = Scan(ctx, root, nil, nil, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled scan: %v", err)
	}
}

func TestScanIntegration(t *testing.T) {
	if os.Getenv("LINTYRANT_GOLANGCI_INTEGRATION") != "1" {
		t.Skip("downloads the pinned release")
	}
	dir := t.TempDir()
	t.Setenv("GOWORK", "off")
	for file, text := range map[string]string{
		"go.mod":       "module example.test/check\n\ngo 1.26.0\n",
		"main.go":      "package check\n",
		"main_test.go": "package check\nfunc unusedTest() {}\n",
		"tagged.go":    "//go:build special\n\npackage check\nfunc dead() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Scan(t.Context(), dir, []string{"./..."}, []string{"special"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Rule != "unused" || got[0].File != "tagged.go" || got[0].Message == "" || got[0].Line != 4 || got[0].Column != 6 {
		t.Fatalf("unexpected findings: %+v", got)
	}
	got, err = Scan(t.Context(), dir, nil, nil, false)
	if err != nil || len(got) != 0 {
		t.Fatalf("clean scan: %+v, %v", got, err)
	}
	got, err = Scan(t.Context(), dir, nil, nil, true)
	if err != nil || len(got) != 1 || got[0].File != "main_test.go" {
		t.Fatalf("tests enabled: %+v, %v", got, err)
	}
	if _, err = Scan(t.Context(), dir, []string{"./missing"}, nil, false); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing package: %v", err)
	}
}

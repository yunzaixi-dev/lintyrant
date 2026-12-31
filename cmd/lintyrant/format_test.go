package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

func formatFixture(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFormatFiles(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("GIT_DIR", filepath.Join(dir, ".git"))
	t.Setenv("GIT_WORK_TREE", dir)
	t.Setenv("GIT_INDEX_FILE", filepath.Join(dir, ".git", "index"))
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(t.Context(), "git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s: %v", args, out, err)
		}
	}
	git("init", "-q")
	if _, err := formatFiles(t.Context(), nil); err == nil {
		t.Fatal("accepted empty repository")
	}
	formatFixture(t, "tracked.go", "package p\n")
	formatFixture(t, "deleted.go", "package p\n")
	git("add", "tracked.go", "deleted.go")
	if err := os.Remove("deleted.go"); err != nil {
		t.Fatal(err)
	}
	formatFixture(t, ".gitignore", "ignored.go\n")
	formatFixture(t, "ignored.go", "package p\n")
	formatFixture(t, "-new\n file.go", "package p\n")
	if err := os.Symlink("tracked.go", "link.go"); err != nil {
		t.Fatal(err)
	}
	got, err := formatFiles(t.Context(), nil)
	slices.Sort(got)
	if err != nil || !slices.Equal(got, []string{"-new\n file.go", "tracked.go"}) {
		t.Fatalf("git selection = %q, %v", got, err)
	}
	if got, err := formatFiles(t.Context(), []string{filepath.Join(dir, "tracked.go")}); err != nil || !slices.Equal(got, []string{"tracked.go"}) {
		t.Fatalf("absolute: %q, %v", got, err)
	}
	staged := []string{"ignored.go", "-new\n file.go"}
	if got, err := formatFiles(t.Context(), slices.Clone(staged)); err != nil || !slices.Equal(got, staged) {
		t.Fatalf("explicit selection = %q, %v", got, err)
	}
	if err := os.Link("tracked.go", "second.go"); err != nil {
		t.Fatal(err)
	}
	if _, err := formatFiles(t.Context(), nil); err == nil {
		t.Fatal("discovery silently skipped hardlinks")
	}
}

func TestFormatExactPath(t *testing.T) {
	t.Chdir(t.TempDir())
	const name = "./-one file.go"
	formatFixture(t, name, "package p\n")
	if got, err := formatFiles(t.Context(), []string{name}); err != nil || !slices.Equal(got, []string{name}) {
		t.Fatalf("explicit path: %q, %v", got, err)
	}
	if err := os.Link(name, "alias.go"); err != nil {
		t.Fatal(err)
	}
	if _, err := formatFiles(t.Context(), []string{name}); err == nil || err.Error() != `multiple hard links to Go file: "./-one file.go"` {
		t.Fatalf("hard link: %v", err)
	}
}

func TestFormatRejectsUnsafePaths(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for _, name := range []string{"source.go", "hard.go", "wrong.txt", "a...b.go"} {
		formatFixture(t, name, "package p\n")
	}
	if err := os.Mkdir("dir.go", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("source.go", "link.go"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", "alias"); err != nil {
		t.Fatal(err)
	}
	if err := os.Link("hard.go", "second.go"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"", "missing.go", "wrong.txt", "link.go", "alias/source.go", "hard.go", "dir.go", "a...b.go",
		filepath.Join(t.TempDir(), "outside.go"), filepath.Join(dir, "alias", "source.go"), "../" + filepath.Base(dir) + "/source.go",
	} {
		if got, err := formatFiles(t.Context(), []string{"source.go", name}); err == nil || len(got) != 0 {
			t.Errorf("accepted %q: %q, %v", name, got, err)
		}
	}
	for _, args := range [][]string{nil, {"-config", "x", "--"}, {"-config", "x", "source.go"}, {"-config", "x", "--", "link.go"}} {
		var logs bytes.Buffer
		if code := runFormat(t.Context(), args, &logs, &logs); code != 2 || logs.Len() == 0 {
			t.Errorf("%q => %d, %s", args, code, &logs)
		}
	}
}

func TestFormatIntegration(t *testing.T) {
	if os.Getenv("LINTYRANT_GOLANGCI_INTEGRATION") != "1" {
		t.Skip("runs the pinned formatter")
	}
	t.Chdir(t.TempDir())
	t.Setenv("GOWORK", "off")
	formatFixture(t, "go.mod", "module example.org/fmt\n\ngo 1.26.0\n")
	formatFixture(t, "custom.yml", "version: '2'\nformatters:\n  enable: [gofumpt]\n")
	const src = "package p\nfunc  F( ){}\n"
	const name = "-one file.go"
	formatFixture(t, name, src)
	formatFixture(t, "other.go", src)
	check := func(code int, flags ...string) {
		t.Helper()
		var out, logs bytes.Buffer
		args := append([]string{"-config", "custom.yml"}, flags...)
		if got := runFormat(t.Context(), append(args, "--", name), &out, &logs); got != code {
			t.Fatalf("%v => %d: %s %s", args, got, &out, &logs)
		}
		if code == 1 && out.Len() == 0 {
			t.Fatalf("missing diff: %s", &logs)
		}
	}
	assertFile := func(path, want string) {
		t.Helper()
		if data, err := os.ReadFile(path); err != nil || string(data) != want {
			t.Fatalf("%s: %q, %v", path, data, err)
		}
	}
	check(1, "-check")
	assertFile(name, src)
	check(0)
	assertFile(name, "package p\n\nfunc F() {}\n")
	assertFile("other.go", src)
	check(0, "-check")
}

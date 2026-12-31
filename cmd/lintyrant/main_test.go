package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/yunzaixi-dev/lintyrant"
)

func TestCLI(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	for name, data := range map[string]string{"go.mod": "module example.org/toy\n\ngo 1.26.0\n", "main.go": "package demo\nfunc  Good( ){}\n", "extra.go": "//go:build prod\n\npackage demo\n\nimport (\n\t\"strings\"\n)\n\nvar    _= strings.TrimSpace\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(code, fixed int, args ...string) {
		t.Helper()
		var out, logs bytes.Buffer
		got := run(t.Context(), append([]string{"check", "-json", "-tests=false"}, args...), &out, &logs)
		var r lintyrant.Report
		if err := json.Unmarshal(out.Bytes(), &r); err != nil || got != code || r.ExitCode() != got || len(r.Fixed) != fixed {
			t.Fatalf("%v => %d: %s %s (%v)", args, got, out.String(), logs.String(), err)
		}
	}
	check(1, 0, "-readonly")
	check(0, 1, "./...")
	check(0, 0)
	check(1, 1, "-tags=prod", "-forbid-import=strings")
	check(2, 0, "./missing")
}

func TestHelpAndErrors(t *testing.T) {
	for _, tc := range []struct {
		args []string
		code int
	}{
		{nil, 2},
		{[]string{"--help"}, 0},
		{[]string{"check", "-h"}, 0},
		{[]string{"check", "-forbid-dep=a"}, 2},
		{[]string{"check", "-cognitive=-1"}, 2},
		{[]string{"check", "-forbid-import="}, 2},
	} {
		var buf bytes.Buffer
		if n := run(t.Context(), tc.args, &buf, &buf); n != tc.code || buf.Len() == 0 {
			t.Errorf("%v => %d: %s", tc.args, n, &buf)
		}
	}
}

func TestText(t *testing.T) {
	var buf bytes.Buffer
	r := lintyrant.Report{Packages: 1, Fixed: []string{"a.go"}, Diagnostics: []lintyrant.Diagnostic{{Rule: "test", File: "a.go", Message: "problem"}}, Error: "incomplete"}
	if err := render(&buf, r, false); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"ERROR", "[test] problem", "fixed a.go", "error: incomplete"} {
		if !bytes.Contains(buf.Bytes(), []byte(s)) {
			t.Errorf("missing %q in %s", s, &buf)
		}
	}
}

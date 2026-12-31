package main

import (
	"bytes"
	"os"
	"testing"
)

func TestAuditFixture(t *testing.T) {
	if os.Getenv("LINTYRANT_SOURCE_INTEGRATION") == "" {
		t.Skip("set LINTYRANT_SOURCE_INTEGRATION=1 to build golangci-lint")
	}
	t.Chdir(t.TempDir())
	if err := os.Mkdir("testdata", 0o700); err != nil {
		t.Fatal(err)
	}
	formatFixture(t, "go.mod", "module example.org/sample\n\ngo 1.26.0\n")
	formatFixture(t, "main.go", "package sample\n")
	formatFixture(t, "testdata/check.go", "package check\n\nfunc    Demo() {} // want File is not properly formatted\n")
	var out, logs bytes.Buffer
	args := []string{"audit", "-fixture=testdata/check.go", "-prefix=gofumpt:", "-rules=main.go", "-require=govet,gofumpt"}
	if code := run(t.Context(), args, &out, &logs); code != 0 || out.String() != "PASS: 2 targets, 0 fixed, 0 findings\n" {
		t.Fatalf("%d: %s %s", code, out.String(), logs.String())
	}
}

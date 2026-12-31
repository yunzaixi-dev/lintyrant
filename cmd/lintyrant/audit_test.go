package main

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/yunzaixi-dev/lintyrant"
)

func TestAudit(t *testing.T) {
	if os.Getenv("LINTYRANT_SOURCE_INTEGRATION") == "" {
		t.Skip("set LINTYRANT_SOURCE_INTEGRATION=1 to build golangci-lint")
	}
	dir := t.TempDir()
	t.Chdir(dir)
	for name, text := range map[string]string{"go.mod": "module example.org/sample\n\ngo 1.26.0\n", "demo.go": "package sample\n\nfunc Demo() {}\n"} {
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		code int
		arg  string
	}{{0, "-require=govet"}, {2, "-require=absent"}, {1, "-require=gofumpt"}} {
		if tc.code == 1 {
			if err := os.WriteFile("demo.go", []byte("package sample\nfunc    Demo( ) {}\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var out, logs bytes.Buffer
		got := run(t.Context(), []string{"audit", "-json", tc.arg, "demo.go"}, &out, &logs)
		var report lintyrant.Report
		if err := json.Unmarshal(out.Bytes(), &report); err != nil || got != tc.code || report.ExitCode() != got || report.Packages != 0 || !bytes.Contains(out.Bytes(), []byte(`"targets":1`)) {
			t.Fatalf("%v: %d %s %s", tc, got, out.String(), logs.String())
		}
	}
}

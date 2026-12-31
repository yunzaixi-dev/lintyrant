package golangci

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequired(t *testing.T) {
	data := []byte(`{"Issues":[],"Report":{"Linters":[{"Name":"critical","Enabled":true},{"Name":"off"}]}}`)
	if _, err := decode(data, []string{"critical"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"off", "absent", ""} {
		if _, err := decode(data, []string{name}); err == nil {
			t.Error(name)
		}
	}
}

func TestExpect(t *testing.T) {
	dir := t.TempDir()
	path := "test.go"
	if err := os.WriteFile(filepath.Join(dir, path), []byte("package demo\nvar x = 1 // want replace\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := Finding{"rule", "do replace", path, 2, 3}
	other := Finding{"rule", "do replace", "src.go", 2, 3}
	cases := func(ds ...Finding) ([]Finding, error) { return verifyCases(dir, path, "rule:do ", ds) }
	got, err := cases(want, other)
	if err != nil || len(got) != 1 || got[0] != other {
		t.Fatal(got, err)
	}
	for _, ds := range [][]Finding{{}, {other}, {want, want}, {{"wrong", "do replace", path, 2, 3}}} {
		if _, err := cases(ds...); err == nil {
			t.Fatal(ds)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, path), []byte("package demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := cases(); err == nil || !strings.Contains(err.Error(), "want") {
		t.Fatal(err)
	}
}

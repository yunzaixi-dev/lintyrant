package vulns

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T) (dir, db string) {
	t.Helper()
	t.Setenv("GOPROXY", "off")
	t.Setenv("GOWORK", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	t.Setenv("GOVERSION", "go1.26.0")
	dir, data := t.TempDir(), t.TempDir()
	write := func(root, name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(dir, "go.mod", "module example.org/demo\n\ngo 1.26.0\n")
	write(dir, "demo.go", `package demo
import "math/bits"
func Safe() int { return bits.Len8(1) }
`)
	write(dir, "extra.go", `//go:build extra && feature

package demo
import "math/bits"
func Risk() int { return bits.OnesCount8(1) }
`)
	write(data, "GO-0000-0001.json", `{
  "id":"GO-0000-0001", "summary":"Synthetic counting bug",
  "affected":[{
   "package":{"name":"stdlib","ecosystem":"Go"},
   "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.99.0"}]}],
   "ecosystem_specific":{"imports":[{"path":"math/bits","symbols":["OnesCount8"]}]}
  }]
 }`)
	return dir, (&url.URL{Scheme: "file", Path: filepath.ToSlash(data)}).String()
}

func TestScanCalled(t *testing.T) {
	dir, db := fixture(t)
	got, err := Scan(t.Context(), dir, db, []string{"."}, []string{"extra", "feature"}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("want one called vulnerability, got %+v", got)
	}
	f := got[0]
	if f.ID != "GO-0000-0001" || filepath.Base(f.File) != "extra.go" || f.Line != 5 || f.Column < 1 || !strings.Contains(f.Message, "math/bits.OnesCount8") || !strings.Contains(f.Message, "1.99.0") {
		t.Fatalf("wrong finding: %+v", f)
	}
}

func TestMalformedReport(t *testing.T) {
	const config = `{"config":{"protocol_version":"v1.0.0"}}`
	for _, report := range []string{
		"", `{}`, config + `{`, config + `{"finding":null}`, config + `{"finding":{"osv":"GO-0000-0001"}}`,
		config + `{"finding":{"trace":[{"module":"stdlib"}]}}`,
		config + `{"finding":{"osv":"GO-0000-0001","trace":[null]}}`,
		config + `{"finding":{"osv":"GO-0000-0001","trace":[{"function":"Bad"}]}}`,
		config + `{"finding":{"osv":"GO-0000-0001","trace":[{"module":"stdlib","package":"x","function":"Bad"}]}}not-json`,
	} {
		if got, err := decode(strings.NewReader(report)); err == nil || len(got) > 0 {
			t.Errorf("invalid report %q returned %+v, %v", report, got, err)
		}
	}
}

func TestScanSubdirectory(t *testing.T) {
	dir, db := fixture(t)
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "extra.go"), filepath.Join(sub, "extra.go")); err != nil {
		t.Fatal(err)
	}
	tags := []string{"feature", "extra"}
	// The root imports the affected package but calls an unaffected symbol.
	got, err := Scan(t.Context(), dir, db, []string{"."}, tags, false)
	if err != nil || len(got) != 0 {
		t.Fatalf("import only: %+v, %v", got, err)
	}
	got, err = Scan(t.Context(), sub, db, nil, tags, false)
	if err != nil || len(got) != 1 {
		t.Fatalf("subdirectory: %+v, %v", got, err)
	}
	file := got[0].File
	if !filepath.IsAbs(file) {
		file = filepath.Join(sub, file)
	}
	if file != filepath.Join(sub, "extra.go") {
		t.Errorf("incorrect file: %q", file)
	}
}

func TestScanErrors(t *testing.T) {
	dir, db := fixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := Scan(ctx, dir, db, nil, nil, false); !errors.Is(err, context.Canceled) || len(got) > 0 {
		t.Fatalf("canceled: %+v, %v", got, err)
	}
	if got, err := Scan(t.Context(), dir, db+"/missing", nil, nil, false); err == nil || len(got) > 0 {
		t.Fatalf("missing database: %+v, %v", got, err)
	}
	if got, err := Scan(t.Context(), dir, db, []string{"./missing"}, nil, false); err == nil || len(got) > 0 {
		t.Fatalf("missing package: %+v, %v", got, err)
	}
}

func TestScanTests(t *testing.T) {
	dir, db := fixture(t)
	const src = `package demo
import "math/bits"
import "testing"
func TestRisk(t *testing.T) { _ = bits.OnesCount8(1) }
`
	if err := os.WriteFile(filepath.Join(dir, "extra_test.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Scan(t.Context(), dir, db, nil, nil, false)
	if err != nil || len(got) != 0 {
		t.Fatalf("excluding tests: %+v, %v", got, err)
	}
	got, err = Scan(t.Context(), dir, db, nil, nil, true)
	if err != nil || len(got) != 1 || filepath.Base(got[0].File) != "extra_test.go" {
		t.Fatalf("including tests: %+v, %v", got, err)
	}
}

func TestScanWorkspaceRoot(t *testing.T) {
	dir, db := fixture(t)
	root := t.TempDir()
	module := filepath.Join(root, "app")
	if err := os.Rename(dir, module); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "go.mod"), []byte("module example.org/other\n\ngo 1.26.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "extra.go"), []byte("package other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(root, "go.work")
	if err := os.WriteFile(work, []byte("go 1.26.0\n\nuse (\n\t./other\n\t./app\n)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOWORK", work)
	got, err := Scan(t.Context(), root, db, []string{"./other/...", "./app/..."}, []string{"extra", "feature"}, false)
	if err != nil || len(got) != 1 || got[0].Module != "example.org/demo" || got[0].File != filepath.Join(module, "extra.go") || got[0].Line != 5 {
		t.Fatalf("workspace: %+v, %v", got, err)
	}
}

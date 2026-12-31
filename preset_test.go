package lintyrant

import (
	"strings"
	"testing"
)

func TestEmbedded(t *testing.T) {
	dir := project(t, `package demo
import "fmt"
func fail() error { return nil }
func F(x *int) int {
 fail()
 fmt.Printf("%d", "no")
 if x == nil { return *x }
 return 1
}
func Deref(p *int) int {return *p}
func H() int {return Deref(nil)}
func G(x int) bool { return x == x }
`)
	c := Config{Dir: dir, Patterns: []string{"."}}
	w, err := load(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	ds, err := w.analyze(Strict())
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, d := range ds {
		found[d.Rule] = true
		if strings.Contains(d.Message, "\x1b") {
			t.Fatal("ANSI in report")
		}
	}
	for _, r := range []string{"errcheck", "printf", "nilaway", "SA4000"} {
		if !found[r] {
			t.Errorf("missing %s: %+v", r, ds)
		}
	}
}

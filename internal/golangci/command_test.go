package golangci

import (
	"slices"
	"testing"
)

func TestCommand(t *testing.T) {
	c := Command(t.Context(), "fmt", "--", "file with spaces.go")
	if !slices.Equal(c.Args, []string{"go", "run", "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.1-0.20261220152440-931ba6c72c94", "fmt", "--", "file with spaces.go"}) {
		t.Fatalf("%q", c.Args)
	}
}

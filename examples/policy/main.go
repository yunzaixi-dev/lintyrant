// Command policy demonstrates embedding Lintyrant in a project-specific gate.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/yunzaixi-dev/lintyrant"
	"github.com/yunzaixi-dev/lintyrant/architecture"
)

func main() {
	rules := append(lintyrant.Strict(),
		architecture.ForbidDependency("example.org/shop/domain", "example.org/shop/transport"),
		architecture.ForbidAPI("os", "Exit"),
		architecture.Cognitive(15),
		architecture.FunctionLines(80),
	)
	report, _ := lintyrant.Check(context.Background(), lintyrant.Config{
		Patterns: os.Args[1:], Tests: true, Analyzers: rules, DuplicateTokens: 100,
	})
	if err := json.NewEncoder(os.Stdout).Encode(report); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	os.Exit(report.ExitCode())
}

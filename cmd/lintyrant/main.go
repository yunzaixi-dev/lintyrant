// Command lintyrant applies the strict Go quality policy to a project.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"

	"github.com/yunzaixi-dev/lintyrant"
	"github.com/yunzaixi-dev/lintyrant/architecture"
	"golang.org/x/tools/go/analysis"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, out, logs io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "fmt":
			return runFormat(ctx, args[1:], out, logs)
		case "audit":
			return runAudit(ctx, args[1:], out, logs)
		}
	}
	if len(args) == 0 || args[0] != "check" {
		if _, err := fmt.Fprintln(logs, "usage: lintyrant {check|audit|fmt} [flags] [paths...]   (use check -h for flags)"); err != nil {
			return 2
		}
		if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
			return 0
		}
		return 2
	}
	flags := flag.NewFlagSet("lintyrant check", flag.ContinueOnError)
	flags.SetOutput(logs)
	cfg := lintyrant.Config{Analyzers: lintyrant.Strict()}
	flags.BoolVar(&cfg.Tests, "tests", true, "include test packages")
	flags.BoolVar(&cfg.ReadOnly, "readonly", false, "report formatting instead of writing Go files")
	flags.BoolVar(&cfg.Vulnerabilities, "vuln", false, "scan reachable vulnerabilities (uses the Go vulnerability database)")
	flags.StringVar(&cfg.Database, "db", "", "govulncheck database URL (requires -vuln)")
	flags.BoolVar(&cfg.GolangCI, "golangci", false, "also run pinned golangci-lint (downloads on first use)")
	tags := flags.String("tags", "", "comma-separated Go build tags")
	asJSON := flags.Bool("json", false, "write one JSON report to stdout")
	flags.IntVar(&cfg.DuplicateTokens, "duplicate-tokens", 0, "report identical function bodies at or above this token count")
	addRules(flags, &cfg)
	if err := flags.Parse(args[1:]); err != nil {
		return parseExit(err)
	}
	if *tags != "" {
		cfg.Tags = strings.Split(*tags, ",")
	}
	cfg.Patterns = flags.Args()
	report, _ := lintyrant.Check(ctx, cfg) // Report includes the execution error.
	return finish(out, logs, report, *asJSON)
}

func parseExit(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	return 2
}

func finish(out, logs io.Writer, report lintyrant.Report, asJSON bool) int {
	if err := render(out, report, asJSON); err != nil {
		_, _ = fmt.Fprintln(logs, err)
		return 2
	}
	return report.ExitCode()
}

func addRules(fs *flag.FlagSet, c *lintyrant.Config) {
	fs.Func("forbid-import", "block an import path and its subpackages (repeatable)", func(s string) error {
		if s == "" {
			return errors.New("missing package path")
		}
		c.Analyzers = append(c.Analyzers, architecture.ForbidImport(s))
		return nil
	})
	pair := func(rule func(string, string) *analysis.Analyzer) func(string) error {
		return func(s string) error {
			a, b, _ := strings.Cut(s, ":")
			if a == "" || b == "" {
				return errors.New("expected two non-empty arguments separated by ':'")
			}
			c.Analyzers = append(c.Analyzers, rule(a, b))
			return nil
		}
	}
	fs.Func("forbid-dep", "ban direct imports from:to (full paths, repeatable)", pair(architecture.ForbidDependency))
	fs.Func("forbid-api", "ban package:symbol (repeatable)", pair(architecture.ForbidAPI))
	limit := func(rule func(int) *analysis.Analyzer) func(string) error {
		return func(s string) error {
			n, err := strconv.Atoi(s)
			if err != nil || n <= 0 {
				return errors.New("expected positive integer")
			}
			c.Analyzers = append(c.Analyzers, rule(n))
			return nil
		}
	}
	fs.Func("cognitive", "maximum cognitive complexity", limit(architecture.Cognitive))
	fs.Func("function-lines", "maximum function lines", limit(architecture.FunctionLines))
	fs.Func("file-lines", "maximum file lines", limit(architecture.FileLines))
}

func render(out io.Writer, r lintyrant.Report, asJSON bool) error {
	if asJSON {
		return json.NewEncoder(out).Encode(r)
	}
	var text strings.Builder
	for _, name := range r.Fixed {
		fmt.Fprintf(&text, "fixed %s\n", name)
	}
	for _, d := range r.Diagnostics {
		fmt.Fprintf(&text, "%s:%d:%d: [%s] %s\n", d.File, d.Line, d.Column, d.Rule, d.Message)
	}
	if r.Error != "" {
		fmt.Fprintf(&text, "error: %s\n", r.Error)
	}
	count, unit := r.Packages, "package variants"
	if r.Targets > 0 {
		count, unit = r.Targets, "targets"
	}
	fmt.Fprintf(&text, "%s: %d %s, %d fixed, %d findings\n", []string{"PASS", "FAIL", "ERROR"}[r.ExitCode()], count, unit, len(r.Fixed), len(r.Diagnostics))
	_, err := io.WriteString(out, text.String())
	return err
}

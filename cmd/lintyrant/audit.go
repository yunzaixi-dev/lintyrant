package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/yunzaixi-dev/lintyrant"
	"github.com/yunzaixi-dev/lintyrant/internal/golangci"
	"github.com/yunzaixi-dev/lintyrant/internal/vulns"
)

// audit preserves an existing golangci-lint policy. Unlike check it never
// applies fixes or adds unrelated analyzers to the selected configuration.
func runAudit(ctx context.Context, args []string, out, logs io.Writer) int {
	fs := flag.NewFlagSet("lintyrant audit", flag.ContinueOnError)
	fs.SetOutput(logs)
	var p golangci.Project
	fs.StringVar(&p.Config, "config", "", "trusted golangci-lint config (default: standard plus gofumpt)")
	fs.StringVar(&p.Rules, "rules", "", "rule source to include in the cache key")
	fs.StringVar(&p.Fixture, "fixture", "", "Go file under testdata with // want annotations")
	fs.StringVar(&p.Prefix, "prefix", "", "linter:message prefix for fixture annotations")
	require := fs.String("require", "", "comma-separated required analyzers")
	vuln := fs.String("vuln", "", "also check reachable vulnerabilities in this package pattern")
	asJSON := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	p.Patterns = fs.Args()
	if *require != "" {
		p.Require = strings.Split(*require, ",")
	}
	report := lintyrant.Report{Diagnostics: []lintyrant.Diagnostic{}, Fixed: []string{}}
	issues, err := p.Scan(ctx, ".")
	for _, i := range issues {
		report.Diagnostics = append(report.Diagnostics, lintyrant.Diagnostic{Rule: i.ID, File: i.File, Line: i.Line, Column: i.Column, Message: i.Message})
	}
	if *vuln != "" {
		findings, e := vulns.Scan(ctx, ".", "", []string{*vuln}, nil, false)
		err = errors.Join(err, e)
		for _, f := range findings {
			report.Diagnostics = append(report.Diagnostics, lintyrant.Diagnostic{Rule: "govulncheck", File: "go.mod", Message: f.ID + " " + f.SinkModule + " " + f.Function})
		}
	}
	if err != nil {
		report.Error = err.Error()
	}
	// Count requested targets, not unknown go/packages variants.
	report.Targets = max(1, len(p.Patterns))
	if p.Fixture != "" {
		report.Targets++
	}
	if *vuln != "" {
		report.Targets++
	}
	if err := render(out, report, *asJSON); err != nil {
		_, _ = fmt.Fprintln(logs, err)
		return 2
	}
	return report.ExitCode()
}

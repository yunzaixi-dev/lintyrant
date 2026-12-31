package main

import (
	"context"
	"flag"
	"io"
	"strings"

	"github.com/yunzaixi-dev/lintyrant"
	"github.com/yunzaixi-dev/lintyrant/audit"
)

// audit preserves an existing golangci-lint policy. Unlike check it never
// applies fixes or adds unrelated analyzers to the selected configuration.
func runAudit(ctx context.Context, args []string, out, logs io.Writer) int {
	fs := flag.NewFlagSet("lintyrant audit", flag.ContinueOnError)
	fs.SetOutput(logs)
	var p audit.Project
	fs.StringVar(&p.Config, "config", "", "trusted golangci-lint config (default: standard plus gofumpt)")
	fs.StringVar(&p.Rules, "rules", "", "rule source to include in the cache key")
	fs.StringVar(&p.Fixture, "fixture", "", "Go file under testdata with // want annotations")
	fs.StringVar(&p.Prefix, "prefix", "", "linter:message prefix for fixture annotations")
	require := fs.String("require", "", "comma-separated required analyzers")
	vuln := fs.String("vuln", "", "also check reachable vulnerabilities in this package pattern")
	asJSON := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return parseExit(err)
	}
	p.Patterns = fs.Args()
	if *require != "" {
		p.Require = strings.Split(*require, ",")
	}
	issues, err := p.Run(ctx, ".", *vuln)
	report := lintyrant.Report{Targets: max(1, fs.NArg()), Diagnostics: make([]lintyrant.Diagnostic, 0, len(issues)), Fixed: []string{}}
	if p.Fixture != "" {
		report.Targets++
	}
	if *vuln != "" {
		report.Targets++
	}
	for _, d := range issues {
		report.Diagnostics = append(report.Diagnostics, lintyrant.Diagnostic{Rule: d.Rule, File: d.File, Line: d.Line, Column: d.Column, Message: d.Message})
	}
	if err != nil {
		report.Error = err.Error()
	}
	return finish(out, logs, report, *asJSON)
}

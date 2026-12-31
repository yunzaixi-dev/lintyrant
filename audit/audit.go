// Package audit runs trusted Go project policies without linking the strict analyzer suite.
package audit

import (
	"context"
	"errors"

	"github.com/yunzaixi-dev/lintyrant/internal/golangci"
	"github.com/yunzaixi-dev/lintyrant/internal/vulns"
)

// Project selects the config, required analyzers, package patterns and optional ruleguard fixture.
type Project golangci.Project

// Diagnostic is a blocking finding, with one-based locations when available.
type Diagnostic = golangci.Finding

// Run checks the project without fixes. A nonempty vuln pattern adds a reachable
// vulnerability scan. On failure the returned diagnostics may be incomplete.
func (p Project) Run(ctx context.Context, dir, vuln string) ([]Diagnostic, error) {
	ds, err := golangci.Project(p).Scan(ctx, dir)
	if vuln == "" {
		return ds, err
	}
	findings, scanErr := vulns.Scan(ctx, dir, "", []string{vuln}, nil, false)
	for _, d := range findings {
		ds = append(ds, Diagnostic{Rule: "govulncheck", File: "go.mod", Message: d.ID + " " + d.SinkModule + " " + d.Function})
	}
	return ds, errors.Join(err, scanErr)
}

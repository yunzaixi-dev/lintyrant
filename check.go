package lintyrant

import (
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/yunzaixi-dev/lintyrant/internal/formatfix"
	"github.com/yunzaixi-dev/lintyrant/internal/golangci"
	"github.com/yunzaixi-dev/lintyrant/internal/vulns"
)

// Report is returned even on failure; Fixed records completed writes, not a promise
// that all files were updated. An incomplete report is never a passing gate.
type Report struct {
	Packages    int          `json:"packages"`
	Targets     int          `json:"targets,omitempty"`
	Fixed       []string     `json:"fixed"`
	Diagnostics []Diagnostic `json:"diagnostics"`
	Error       string       `json:"error,omitempty"`
}

// ExitCode returns 0 for a clean check, 1 for findings or 2 for failure.
func (r Report) ExitCode() int {
	if r.Error != "" || (r.Packages == 0 && r.Targets == 0) {
		return 2
	}
	if len(r.Diagnostics) > 0 {
		return 1
	}
	return 0
}

// Check formats selected source files and analyzes the resulting program. It
// returns an error for invalid input or a failed check, not for lint findings.
func Check(ctx context.Context, c Config) (Report, error) {
	r := Report{Fixed: []string{}, Diagnostics: []Diagnostic{}}
	err := r.run(ctx, c)
	r.Diagnostics = ordered(r.Diagnostics)
	if err != nil {
		r.Error = err.Error()
	}
	return r, err
}

func (r *Report) run(ctx context.Context, c Config) error {
	if err := c.prepare(); err != nil {
		return err
	}
	if err := r.checkGo(ctx, c); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.Vulnerabilities {
		ds, err := vulns.Scan(ctx, c.Dir, c.Database, c.Patterns, c.Tags, c.Tests)
		if err != nil {
			return fmt.Errorf("govulncheck: %w", err)
		}
		for _, d := range ds {
			r.Diagnostics = append(r.Diagnostics, Diagnostic{"govulncheck/" + d.ID, relative(c.Dir, d.File), d.Line, d.Column, d.Message})
		}
	}
	if c.GolangCI {
		ds, err := golangci.Scan(ctx, c.Dir, c.Patterns, c.Tags, c.Tests)
		if err != nil {
			return fmt.Errorf("golangci-lint: %w", err)
		}
		for _, d := range ds {
			r.Diagnostics = append(r.Diagnostics, Diagnostic{"golangci/" + d.Rule, relative(c.Dir, d.File), d.Line, d.Column, d.Message})
		}
	}
	return ctx.Err()
}

func (r *Report) checkGo(ctx context.Context, c Config) error {
	w, err := load(ctx, c)
	if err != nil {
		return err
	}
	if err := r.format(ctx, w, !c.ReadOnly); err != nil {
		return err
	}
	if len(r.Fixed) > 0 {
		w, err = load(ctx, c)
		if err != nil {
			return fmt.Errorf("recheck: %w", err)
		}
		if err := r.format(ctx, w, false); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.Packages = len(w.pkgs)
	if c.DuplicateTokens > 0 {
		r.Diagnostics = append(r.Diagnostics, w.duplicates(c.DuplicateTokens)...)
	}
	ds, err := w.cached(c)
	r.Diagnostics = append(r.Diagnostics, ds...)
	return err
}

func (r *Report) format(ctx context.Context, w *workspace, write bool) error {
	for _, path := range slices.Sorted(maps.Keys(w.files)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		f := w.files[path]
		name := relative(w.root, path)
		changed, err := formatfix.File(w.root, path, f.src, f.lang, write)
		if changed && write {
			r.Fixed = append(r.Fixed, name)
		}
		if err != nil {
			return fmt.Errorf("format %s: %w", name, err)
		}
		if changed && !write {
			r.Diagnostics = append(r.Diagnostics, Diagnostic{"format", name, 1, 1, "run lintyrant check to format this file"})
		}
	}
	return nil
}

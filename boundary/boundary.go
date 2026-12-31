// Package boundary checks Go package dependencies against caller-defined rules.
package boundary

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"slices"
	"strings"
)

// Within reports whether path names prefix or one of its subpackages.
func Within(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// Under matches any of the given package trees.
func Under(path string, roots ...string) bool {
	return slices.ContainsFunc(roots, func(root string) bool { return Within(path, root) })
}

// Local checks imports below root/ using relative package names. Importers
// outside root/ cannot reach below it. Other imports, including root itself, pass.
func Local(root string, allow func(from, to string) bool) func(string, string) bool {
	return func(from, to string) bool {
		dep, local := strings.CutPrefix(to, root+"/")
		pkg, inside := strings.CutPrefix(from, root+"/")
		return !local || (inside && allow(pkg, dep))
	}
}

// Config selects the packages and import policy for Check.
type Config struct {
	Dir         string
	Patterns    []string
	TagSets     []string // Each entry is a separate -tags value; nil inherits the build environment.
	Transitive  bool     // Check all production dependencies instead of just direct imports.
	TestImports bool     // Include same-package test imports, never external test imports.
	Allow       func(from, to string) bool
}

// Check reports each disallowed dependency of the selected packages.
func Check(ctx context.Context, cfg Config) error {
	if cfg.Allow == nil {
		return errors.New("boundary: Allow is required")
	}
	if len(cfg.TagSets) == 0 {
		return cfg.check(ctx)
	}
	var failures []error
	for _, tags := range cfg.TagSets {
		if err := cfg.check(ctx, "-tags", tags); err != nil {
			failures = append(failures, fmt.Errorf("tags=%q: %w", tags, err))
		}
	}
	return errors.Join(failures...)
}

func (cfg Config) check(ctx context.Context, flags ...string) error {
	format := `{{.ImportPath}} {{join .Imports " "}}`
	if cfg.Transitive {
		flags = append(flags, "-deps")
		format = `{{.ImportPath}} {{join .Deps " "}}`
	}
	if cfg.TestImports {
		format += ` {{join .TestImports " "}}`
	}
	args := append([]string{"list", "-f", `{{if not .DepOnly}}` + format + `{{end}}`}, flags...)
	args = append(args, "--")
	cmd := exec.CommandContext(ctx, "go", append(args, cfg.Patterns...)...)
	cmd.Dir = cfg.Dir
	out, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return fmt.Errorf("go list: %w: %s", err, strings.TrimSpace(string(exit.Stderr)))
		}
		return fmt.Errorf("go list: %w", err)
	}
	if len(out) == 0 {
		return fmt.Errorf("go list: no packages matched %v", cfg.Patterns)
	}
	var failures []error
	for line := range strings.Lines(string(out)) {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		for _, dep := range fields[1:] {
			if !cfg.Allow(fields[0], dep) {
				failures = append(failures, fmt.Errorf("%s -> %s", fields[0], dep))
			}
		}
	}
	return errors.Join(failures...)
}

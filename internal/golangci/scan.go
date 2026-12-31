// Package golangci runs a pinned golangci-lint with or without project configuration.
package golangci

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

type Finding struct {
	Rule, Message, File string
	Line, Column        int
}

// Command builds the pinned source tool with the caller's Go toolchain. Unlike
// the prebuilt adapter it can handle newer compiler export data and project configs.
func Command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "go", append([]string{"run", "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.1-0.20261220152440-931ba6c72c94"}, args...)...)
	cmd.Env = append(os.Environ(), "GOFLAGS=-buildvcs=false", "GOPACKAGESDRIVER=off")
	return cmd
}

// Scan runs the default linters; an empty pattern list selects ./....
func Scan(ctx context.Context, dir string, patterns, tags []string, tests bool) ([]Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tool, err := executable(ctx)
	if err != nil {
		return nil, fmt.Errorf("golangci-lint %s: %w", version, err)
	}
	cmd := exec.CommandContext(ctx, tool, "run", "--no-config", "--uniq-by-line=false",
		fmt.Sprintf("--tests=%t", tests))
	cmd.Env = append(os.Environ(), "GOFLAGS=-buildvcs=false", "GOPACKAGESDRIVER=off")
	if len(tags) > 0 {
		cmd.Args = append(cmd.Args, "--build-tags="+strings.Join(tags, ","))
	}
	return Project{Patterns: patterns}.execute(ctx, dir, cmd)
}

// Project runs a trusted repository config, optionally checking a ruleguard
// fixture. Only exact matches inside a testdata package may be consumed.
type Project struct {
	Config, Rules, Fixture, Prefix string
	Require, Patterns              []string
}

func (p Project) Scan(ctx context.Context, dir string) ([]Finding, error) {
	if p.Config == "" {
		file, err := os.CreateTemp("", "lintyrant-*.yml")
		if err != nil {
			return nil, err
		}
		defer func() { _ = os.Remove(file.Name()) }()
		_, err = file.WriteString("version: '2'\nformatters:\n  enable: [gofumpt]\nrun:\n  relative-path-mode: gomod\n  modules-download-mode: readonly\n")
		if err := cmp.Or(err, file.Close()); err != nil {
			return nil, err
		}
		p.Config = file.Name()
	}
	cmd := Command(ctx, "run", "--output.text.path="+os.DevNull, "--modules-download-mode=readonly", "--config", p.Config)
	if p.Rules != "" {
		// golangci-lint keys its cache by config, not by the content at a rule path.
		data, err := os.ReadFile(filepath.Join(dir, p.Rules))
		if err != nil {
			return nil, err
		}
		cmd.Args = append(cmd.Args, fmt.Sprintf("--build-tags=rules_%x", sha256.Sum256(data)))
	}
	return p.execute(ctx, dir, cmd)
}

func (p Project) execute(ctx context.Context, dir string, cmd *exec.Cmd) ([]Finding, error) {
	cmd.Dir = dir
	cmd.Args = append(cmd.Args, "--fix=false", "--issues-exit-code=0", "--output.json.path=stdout",
		"--show-stats=false", "--max-issues-per-linter=0", "--max-same-issues=0", "--")
	if len(p.Patterns) == 0 {
		p.Patterns = []string{"./..."}
	}
	cmd.Args = append(cmd.Args, p.Patterns...)
	if p.Fixture != "" {
		if !filepath.IsLocal(p.Fixture) || filepath.Clean(p.Fixture) != p.Fixture ||
			!slices.Contains(strings.Split(filepath.ToSlash(p.Fixture), "/"), "testdata") || p.Prefix == "" {
			return nil, fmt.Errorf("expected local testdata fixture and diagnostic prefix")
		}
		cmd.Args = append(cmd.Args, "./"+filepath.ToSlash(filepath.Dir(p.Fixture)))
	} else if p.Prefix != "" {
		return nil, fmt.Errorf("missing fixture")
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("golangci-lint: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	ds, err := decode(data, p.Require)
	if err == nil && p.Fixture != "" {
		return verifyCases(dir, p.Fixture, p.Prefix, ds)
	}
	return ds, err
}

func decode(data []byte, required []string) ([]Finding, error) {
	var out struct {
		Issues []struct {
			FromLinter, Text string
			Pos              struct {
				Filename     string
				Line, Column int
			}
		}
		Report struct {
			Error   string
			Linters []struct {
				Name    string
				Enabled bool
			}
		}
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("golangci-lint JSON: %w", err)
	}
	if out.Report.Error != "" {
		return nil, fmt.Errorf("golangci-lint: %s", out.Report.Error)
	}
	if out.Issues == nil {
		return nil, fmt.Errorf("golangci-lint JSON: missing Issues array")
	}
	enabled := map[string]bool{}
	for _, l := range out.Report.Linters {
		enabled[l.Name] = l.Enabled
	}
	for _, name := range required {
		if name == "" || !enabled[name] {
			return nil, fmt.Errorf("missing analyzer: %s", name)
		}
	}
	var findings []Finding
	for n, i := range out.Issues {
		if i.FromLinter == "" || i.Text == "" || i.Pos.Filename == "" {
			return nil, fmt.Errorf("golangci-lint JSON: incomplete issue %d", n)
		}
		findings = append(findings, Finding{i.FromLinter, i.Text, i.Pos.Filename, i.Pos.Line, i.Pos.Column})
	}
	return findings, nil
}

func verifyCases(dir, path, prefix string, ds []Finding) ([]Finding, error) {
	data, err := os.ReadFile(filepath.Join(dir, path))
	if err != nil {
		return nil, err
	}
	var expected, got []string
	for i, line := range strings.Split(string(data), "\n") {
		if _, want, ok := strings.Cut(line, "// want "); ok {
			expected = append(expected, fmt.Sprintf("%d:%s%s", i+1, prefix, strings.TrimSpace(want)))
		}
	}
	if len(expected) == 0 {
		return nil, fmt.Errorf("%s: no // want annotations", path)
	}
	var rest []Finding
	for _, d := range ds {
		if filepath.Clean(d.File) == path {
			got = append(got, fmt.Sprintf("%d:%s:%s", d.Line, d.Rule, d.Message))
		} else {
			rest = append(rest, d)
		}
	}
	slices.Sort(expected)
	slices.Sort(got)
	if !slices.Equal(expected, got) {
		return nil, fmt.Errorf("%s: expected %q; got %q", path, expected, got)
	}
	return rest, nil
}

package golangci

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Project runs a trusted repository config, optionally checking a ruleguard
// fixture. Only exact matches inside a testdata package may be consumed.
type Project struct {
	Config, Rules, Fixture, Prefix string
	Require, Patterns              []string
}

func (p Project) Scan(ctx context.Context, dir string) ([]Finding, error) {
	args := []string{"run", "--fix=false", "--issues-exit-code=0", "--show-stats=false", "--output.text.path=" + os.DevNull, "--output.json.path=stdout", "--max-issues-per-linter=0", "--max-same-issues=0", "--modules-download-mode=readonly"}
	if p.Config == "" {
		file, err := os.CreateTemp("", "lintyrant-*.yml")
		if err != nil {
			return nil, err
		}
		defer func() { _ = os.Remove(file.Name()) }()
		_, err = file.WriteString("version: '2'\nformatters:\n  enable: [gofumpt]\nrun:\n  relative-path-mode: gomod\n  modules-download-mode: readonly\n")
		closeErr := file.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		p.Config = file.Name()
	}
	args = append(args, "--config", p.Config)
	if p.Rules != "" {
		// golangci-lint keys its cache by config, not by the content at a rule path.
		data, err := os.ReadFile(filepath.Join(dir, p.Rules))
		if err != nil {
			return nil, err
		}
		args = append(args, fmt.Sprintf("--build-tags=rules_%x", sha256.Sum256(data)))
	}
	if len(p.Patterns) == 0 {
		p.Patterns = []string{"./..."}
	}
	args = append(append(args, "--"), p.Patterns...)
	if p.Fixture != "" {
		if !filepath.IsLocal(p.Fixture) || filepath.Clean(p.Fixture) != p.Fixture || !slices.Contains(strings.Split(filepath.ToSlash(p.Fixture), "/"), "testdata") || p.Prefix == "" {
			return nil, fmt.Errorf("expected local testdata fixture and diagnostic prefix")
		}
		args = append(args, "./"+filepath.ToSlash(filepath.Dir(p.Fixture)))
	} else if p.Prefix != "" {
		return nil, fmt.Errorf("missing fixture")
	}
	cmd := Command(ctx, args...)
	cmd.Dir = dir
	ds, err := execute(ctx, cmd, p.Require)
	if err != nil || p.Fixture == "" {
		return ds, err
	}
	return verifyCases(dir, p.Fixture, p.Prefix, ds)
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
			got = append(got, fmt.Sprintf("%d:%s:%s", d.Line, d.ID, d.Message))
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

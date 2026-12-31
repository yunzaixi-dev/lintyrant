// Package golangci runs a pinned golangci-lint without loading project configuration.
package golangci

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

type Finding struct {
	ID, Message, File string
	Line, Column      int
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
	args := []string{
		"run", "--no-config", "--fix=false", "--issues-exit-code=0",
		"--output.json.path=stdout", "--show-stats=false", "--tests=" + strconv.FormatBool(tests),
		"--max-issues-per-linter=0", "--max-same-issues=0", "--uniq-by-line=false",
	}
	if len(tags) > 0 {
		args = append(args, "--build-tags="+strings.Join(tags, ","))
	}
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	args = append(args, "--")
	cmd := exec.CommandContext(ctx, tool, append(args, patterns...)...)
	cmd.Dir = dir
	return execute(ctx, cmd, nil)
}

func execute(ctx context.Context, cmd *exec.Cmd, required []string) ([]Finding, error) {
	cmd.Env = append(os.Environ(), "GOFLAGS=-buildvcs=false", "GOPACKAGESDRIVER=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	data, err := cmd.Output()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("golangci-lint: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return decode(data, required)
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

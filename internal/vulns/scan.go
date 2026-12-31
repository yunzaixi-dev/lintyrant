// Package vulns reports reachable vulnerabilities using govulncheck.
package vulns

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/vuln/scan"
)

// Finding identifies a vulnerable symbol and the caller in the scanned code.
type Finding struct {
	ID, Message, File, Module string
	SinkModule, Function      string
	Line, Column              int
}

// Scan checks Go package patterns in dir, using govulncheck's default database
// when db is empty. The default package pattern is "./...".
func Scan(ctx context.Context, dir, db string, patterns, tags []string, tests bool) ([]Finding, error) {
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	env := append(os.Environ(), "GOFLAGS=-buildvcs=false", "GOPACKAGESDRIVER=off")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dir, patterns, modules, err := scanTargets(ctx, dir, patterns, tags, env)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	args := []string{"-json", "-C", dir}
	if db != "" {
		args = append(args, "-db", db)
	}
	if len(tags) > 0 {
		args = append(args, "-tags", strings.Join(tags, ","))
	}
	if tests {
		args = append(args, "-test")
	}
	args = append(args, "--")
	cmd := scan.Command(ctx, append(args, patterns...)...)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start govulncheck: %w", err)
	}
	if err := cmd.Wait(); err != nil {
		if text := strings.TrimSpace(stderr.String()); text != "" {
			return nil, fmt.Errorf("govulncheck: %w: %s", err, text)
		}
		return nil, fmt.Errorf("govulncheck: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	findings, err := decode(&out)
	if err != nil || len(findings) == 0 {
		return nil, err
	}
	// govulncheck uses module-relative paths, even when -C names a subdirectory.
	for i, f := range findings {
		if f.File != "" {
			root := modules[f.Module]
			if root == "" {
				return nil, fmt.Errorf("missing directory for caller module %q", f.Module)
			}
			findings[i].File = filepath.Join(root, f.File)
		}
	}
	return findings, nil
}

func scanTargets(ctx context.Context, dir string, patterns, tags, env []string) (string, []string, map[string]string, error) {
	cfg := &packages.Config{Context: ctx, Dir: dir, Env: env, Mode: packages.NeedName | packages.NeedModule}
	if len(tags) > 0 {
		cfg.BuildFlags = []string{"-tags=" + strings.Join(tags, ",")}
	}
	roots, err := packages.Load(cfg, patterns...)
	if err != nil {
		return "", nil, nil, err
	}
	modules := make(map[string]string)
	var anchor string
	for _, p := range roots {
		if len(p.Errors) != 0 {
			return "", nil, nil, p.Errors[0]
		}
		if m := p.Module; m != nil {
			modules[m.Path] = m.Dir
			if m.Main && anchor == "" {
				anchor = m.Dir
			}
		}
	}
	// govulncheck requires a go.mod at or above -C. At a workspace
	// root, use a member module and the packages resolved from the original dir.
	if anchor != "" {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return "", nil, nil, err
		}
		if rel, err := filepath.Rel(anchor, abs); err != nil || !filepath.IsLocal(rel) {
			dir = anchor
			patterns = make([]string, len(roots))
			for i, p := range roots {
				patterns[i] = p.PkgPath
			}
		}
	}
	return dir, patterns, modules, nil
}

type frame struct {
	Module, Package, Receiver, Function string
	Position                            *struct {
		Filename     string
		Line, Column int
	}
}

func decode(r io.Reader) ([]Finding, error) {
	dec := json.NewDecoder(r)
	var header struct {
		Config struct {
			Protocol string `json:"protocol_version"`
		}
	}
	if err := dec.Decode(&header); err != nil {
		return nil, fmt.Errorf("decode govulncheck config: %w", err)
	}
	if header.Config.Protocol != "v1.0.0" {
		return nil, fmt.Errorf("unexpected govulncheck protocol %q", header.Config.Protocol)
	}
	var findings []Finding
	for {
		var m struct {
			Progress, SBOM, OSV *struct{}
			Finding             *struct {
				OSV          string
				FixedVersion string `json:"fixed_version"`
				Trace        []frame
			}
		}
		if err := dec.Decode(&m); err == io.EOF {
			return findings, nil
		} else if err != nil {
			return nil, fmt.Errorf("decode govulncheck report: %w", err)
		}
		f := m.Finding
		if f == nil {
			if m.Progress == nil && m.SBOM == nil && m.OSV == nil {
				return nil, fmt.Errorf("invalid govulncheck message")
			}
			continue
		}
		if f.OSV == "" || len(f.Trace) == 0 {
			return nil, fmt.Errorf("invalid govulncheck finding: missing OSV or trace")
		}
		// The first frame is the vulnerable symbol. Module and package
		// notifications have no function and do not prove reachability.
		sink := f.Trace[0]
		for _, fr := range f.Trace {
			if fr.Module == "" || (fr.Function != "" && fr.Package == "") || (len(f.Trace) > 1 && fr.Function == "") {
				return nil, fmt.Errorf("invalid govulncheck trace for %s", f.OSV)
			}
		}
		if sink.Function == "" {
			continue
		}
		symbol := sink.Function
		if sink.Receiver != "" {
			symbol = sink.Receiver + "." + symbol
		}
		finding := Finding{ID: f.OSV, SinkModule: sink.Module, Function: sink.Function, Message: "calls vulnerable " + sink.Package + "." + symbol}
		if f.FixedVersion != "" {
			finding.Message += " (fixed in " + f.FixedVersion + ")"
		}
		// Prefer the closest caller in the entry module. With -test, the
		// outermost frame can be a generated main in the Go build cache.
		entry := f.Trace[len(f.Trace)-1].Module
		for _, caller := range f.Trace[1:] {
			pos := caller.Position
			if caller.Module == entry && pos != nil && pos.Line > 0 && filepath.IsLocal(pos.Filename) {
				finding.Module = caller.Module
				finding.File, finding.Line, finding.Column = filepath.FromSlash(pos.Filename), pos.Line, pos.Column
				break
			}
		}
		findings = append(findings, finding)
	}
}

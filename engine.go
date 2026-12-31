// Package lintyrant runs a typed Go quality policy on trusted source trees.
package lintyrant

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/packages"
)

// Config selects a Go build and the checks on its initial packages.
// Nil Analyzers selects the strict preset. Formatting is automatic unless ReadOnly.
type Config struct {
	Cache           *Cache
	PolicyKey       string // non-empty revision of the policy and any external analyzer inputs
	Dir             string
	Patterns        []string
	Tags            []string
	Tests           bool
	ReadOnly        bool
	Analyzers       []*analysis.Analyzer
	Vulnerabilities bool
	Database        string
	GolangCI        bool
	DuplicateTokens int // minimum size of matching function bodies; zero disables
}

// Diagnostic is a blocking finding. Locations are physical, one-based when available.
type Diagnostic struct {
	Rule    string `json:"rule"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	Message string `json:"message"`
}

func ordered(ds []Diagnostic) []Diagnostic {
	slices.SortFunc(ds, func(a, b Diagnostic) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Message, b.Message))
	})
	return slices.Compact(ds)
}

func relative(root, path string) string {
	if filepath.IsAbs(path) {
		if rel, err := filepath.Rel(root, path); err == nil {
			path = rel
		}
	}
	return filepath.ToSlash(path)
}

type source struct {
	src  []byte
	lang string
}

type workspace struct {
	keys         digests
	files        map[string]source
	root         string
	pkgs         []*packages.Package
	nilAwayScope string
}

func load(ctx context.Context, c Config) (*workspace, error) {
	cfg := &packages.Config{Dir: c.Dir, Context: ctx, Mode: packages.LoadAllSyntax | packages.NeedModule | packages.NeedForTest, Tests: c.Tests}
	// Use Go's default module mode (including automatic vendoring). In particular,
	// never inherit -mod=mod, -overlay or -toolexec from a developer's GOFLAGS.
	cfg.Env = append(os.Environ(), "GOFLAGS=-buildvcs=false", "GOPACKAGESDRIVER=off")
	if len(c.Tags) > 0 {
		cfg.BuildFlags = []string{"-tags=" + strings.Join(c.Tags, ",")}
	}
	// Keep the bytes behind each local syntax tree, not a later read of its path.
	var snapshots, parsed sync.Map
	caching := c.Cache != nil && c.PolicyKey != ""
	cfg.ParseFile = func(fset *token.FileSet, name string, data []byte) (*ast.File, error) {
		f, err := parser.ParseFile(fset, name, data, parser.ParseComments|parser.AllErrors|parser.SkipObjectResolution)
		if caching && err == nil {
			parsed.Store(f, sha256.Sum256(data))
		}
		if err == nil && filepath.IsLocal(relative(c.Dir, name)) && !ast.IsGenerated(f) {
			snapshots.Store(f, data)
		}
		return f, err
	}
	pkgs, err := packages.Load(cfg, c.Patterns...)
	if err != nil {
		return nil, err
	}
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("no Go packages match %q", c.Patterns)
	}
	for p := range packages.Postorder(pkgs) {
		if len(p.Errors) > 0 {
			return nil, fmt.Errorf("load %s: %v", p.ID, p.Errors[0])
		}
	}
	w := &workspace{root: c.Dir, files: make(map[string]source)}
	for _, p := range pkgs {
		if p.Name == "main" && strings.HasSuffix(p.PkgPath, ".test") && len(p.GoFiles) == 1 && !strings.HasSuffix(p.GoFiles[0], ".go") {
			continue
		}
		w.pkgs = append(w.pkgs, p)
		// Even explicit package patterns must not rewrite third-party modules.
		if p.Module != nil && !p.Module.Main {
			continue
		}
		if slices.Contains(strings.Split(relative(c.Dir, p.Dir), "/"), "vendor") {
			continue
		}
		lang := ""
		if p.Module != nil && p.Module.GoVersion != "" {
			lang = "go" + p.Module.GoVersion
		}
		// cgo replaces originals with compiler inputs in Syntax. Only GoFiles
		// names editable sources; prefer the loader's bytes when available.
		syntax := make(map[string]*ast.File, len(p.Syntax))
		for _, f := range p.Syntax {
			syntax[p.Fset.PositionFor(f.Pos(), false).Filename] = f
		}
		for _, name := range p.GoFiles {
			if _, ok := w.files[name]; ok || filepath.Ext(name) != ".go" || !filepath.IsLocal(relative(c.Dir, name)) {
				continue
			}
			if f := syntax[name]; f != nil {
				if raw, ok := snapshots.Load(f); ok {
					w.files[name] = source{raw.([]byte), lang}
				}
				continue
			}
			data, err := os.ReadFile(name)
			if err != nil {
				return nil, err
			}
			f, err := parser.ParseFile(token.NewFileSet(), name, data, parser.PackageClauseOnly|parser.ParseComments)
			if err != nil {
				return nil, err
			}
			if !ast.IsGenerated(f) {
				w.files[name] = source{data, lang}
			}
		}
	}
	w.nilAwayScope = w.nilAwayPackages()
	if caching {
		w.keys, err = w.fingerprints(c, &parsed)
		if err != nil {
			return nil, err
		}
	}
	return w, nil
}

func (w *workspace) analyze(rules []*analysis.Analyzer) ([]Diagnostic, error) {
	groups, err := w.analyzePackages(rules)
	ds := []Diagnostic{}
	for _, group := range groups {
		ds = append(ds, group...)
	}
	return ordered(ds), err
}

func (w *workspace) analyzePackages(rules []*analysis.Analyzer) (map[*packages.Package][]Diagnostic, error) {
	restore, err := w.configureNilAway(rules)
	if err != nil {
		return nil, err
	}
	defer restore()
	graph, err := checker.Analyze(rules, w.pkgs, nil)
	if err != nil {
		return nil, err
	}
	ds := map[*packages.Package][]Diagnostic{}
	for a := range graph.All() {
		if a.Err != nil {
			return nil, fmt.Errorf("%s: %w", a, a.Err)
		}
		if !a.IsRoot {
			continue
		}
		for _, d := range a.Diagnostics {
			pos := a.Package.Fset.PositionFor(d.Pos, false)
			ds[a.Package] = append(ds[a.Package], Diagnostic{a.Analyzer.Name, relative(w.root, pos.Filename), pos.Line, pos.Column, d.Message})
		}
	}
	return ds, nil
}

var buildTag = regexp.MustCompile(`^[\pL\pN_.]+$`)

func (c *Config) prepare() error {
	root, err := filepath.Abs(c.Dir)
	if err != nil {
		return err
	}
	c.Dir, err = filepath.EvalSymlinks(root)
	if err != nil {
		return err
	}
	if len(c.Patterns) == 0 {
		c.Patterns = []string{"./..."}
	}
	for _, p := range c.Patterns {
		if strings.TrimSpace(p) == "" || strings.HasPrefix(p, "-") {
			return fmt.Errorf("invalid package pattern %q", p)
		}
	}
	for _, tag := range c.Tags {
		if !buildTag.MatchString(tag) {
			return fmt.Errorf("invalid build tag %q", tag)
		}
	}
	if c.DuplicateTokens < 0 {
		return fmt.Errorf("negative duplicate token threshold")
	}
	if c.Database != "" && !c.Vulnerabilities {
		return fmt.Errorf("database requires vulnerability scanning")
	}
	if c.Analyzers == nil {
		c.Analyzers = Strict()
	}
	if len(c.Analyzers) == 0 {
		return fmt.Errorf("empty policy")
	}
	seen := map[string]bool{}
	for _, rule := range c.Analyzers {
		if rule == nil {
			return fmt.Errorf("nil analyzer")
		}
		if seen[rule.Name] {
			return fmt.Errorf("duplicate analyzer %q", rule.Name)
		}
		seen[rule.Name] = true
	}
	return analysis.Validate(c.Analyzers)
}

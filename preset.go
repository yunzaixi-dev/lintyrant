package lintyrant

import (
	"slices"
	"strings"
	"sync"

	"github.com/kisielk/errcheck/errcheck"
	"go.uber.org/nilaway"
	"go.uber.org/nilaway/config"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/appends"
	"golang.org/x/tools/go/analysis/passes/asmdecl"
	"golang.org/x/tools/go/analysis/passes/assign"
	"golang.org/x/tools/go/analysis/passes/atomic"
	"golang.org/x/tools/go/analysis/passes/bools"
	"golang.org/x/tools/go/analysis/passes/buildtag"
	"golang.org/x/tools/go/analysis/passes/cgocall"
	"golang.org/x/tools/go/analysis/passes/composite"
	"golang.org/x/tools/go/analysis/passes/copylock"
	"golang.org/x/tools/go/analysis/passes/defers"
	"golang.org/x/tools/go/analysis/passes/directive"
	"golang.org/x/tools/go/analysis/passes/errorsas"
	"golang.org/x/tools/go/analysis/passes/framepointer"
	"golang.org/x/tools/go/analysis/passes/hostport"
	"golang.org/x/tools/go/analysis/passes/httpresponse"
	"golang.org/x/tools/go/analysis/passes/ifaceassert"
	"golang.org/x/tools/go/analysis/passes/loopclosure"
	"golang.org/x/tools/go/analysis/passes/lostcancel"
	"golang.org/x/tools/go/analysis/passes/nilfunc"
	"golang.org/x/tools/go/analysis/passes/printf"
	"golang.org/x/tools/go/analysis/passes/shift"
	"golang.org/x/tools/go/analysis/passes/sigchanyzer"
	"golang.org/x/tools/go/analysis/passes/slog"
	"golang.org/x/tools/go/analysis/passes/stdmethods"
	"golang.org/x/tools/go/analysis/passes/stdversion"
	"golang.org/x/tools/go/analysis/passes/stringintconv"
	"golang.org/x/tools/go/analysis/passes/structtag"
	"golang.org/x/tools/go/analysis/passes/testinggoroutine"
	"golang.org/x/tools/go/analysis/passes/tests"
	"golang.org/x/tools/go/analysis/passes/timeformat"
	"golang.org/x/tools/go/analysis/passes/unmarshal"
	"golang.org/x/tools/go/analysis/passes/unreachable"
	"golang.org/x/tools/go/analysis/passes/unsafeptr"
	"golang.org/x/tools/go/analysis/passes/unusedresult"
	"golang.org/x/tools/go/analysis/passes/waitgroup"
	"honnef.co/go/tools/staticcheck"
)

// Strict returns a fresh list of vet passes, errcheck, NilAway and Staticcheck SA checks.
// Treat the upstream analyzer objects as immutable. Append project-specific rules to the list.
func Strict() []*analysis.Analyzer {
	rules := []*analysis.Analyzer{
		appends.Analyzer,
		asmdecl.Analyzer,
		assign.Analyzer,
		atomic.Analyzer,
		bools.Analyzer,
		buildtag.Analyzer,
		cgocall.Analyzer,
		composite.Analyzer,
		copylock.Analyzer,
		defers.Analyzer,
		directive.Analyzer,
		errorsas.Analyzer,
		framepointer.Analyzer,
		hostport.Analyzer,
		httpresponse.Analyzer,
		ifaceassert.Analyzer,
		loopclosure.Analyzer,
		lostcancel.Analyzer,
		nilfunc.Analyzer,
		printf.Analyzer,
		shift.Analyzer,
		sigchanyzer.Analyzer,
		slog.Analyzer,
		stdmethods.Analyzer,
		stdversion.Analyzer,
		stringintconv.Analyzer,
		structtag.Analyzer,
		testinggoroutine.Analyzer,
		tests.Analyzer,
		timeformat.Analyzer,
		unmarshal.Analyzer,
		unreachable.Analyzer,
		unsafeptr.Analyzer,
		unusedresult.Analyzer,
		waitgroup.Analyzer,
		errcheck.Analyzer, nilaway.Analyzer,
	}
	for _, rule := range staticcheck.Analyzers {
		rules = append(rules, rule.Analyzer)
	}
	return rules
}

// NilAway config is a process-wide analyzer flag set. Serialize runs which use
// it, restore the caller's settings and limit inference to first-party packages.
var nilMu sync.Mutex

// Derive the inference scope from all selected roots, not just cache misses.
func (w *workspace) nilAwayPackages() string {
	var names []string
	for _, p := range w.pkgs {
		name := p.PkgPath
		if p.Module != nil && p.Module.Path != "" {
			name = p.Module.Path
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return strings.Join(slices.Compact(names), ",")
}

func (w *workspace) configureNilAway(rules []*analysis.Analyzer) (func(), error) {
	if !slices.Contains(rules, nilaway.Analyzer) {
		return func() {}, nil
	}
	nilMu.Lock()
	flags := &config.Analyzer.Flags
	include := flags.Lookup(config.IncludePkgsFlag).Value
	pretty := flags.Lookup(config.PrettyPrintFlag).Value
	before, colors := include.String(), pretty.String()
	restore := func() { _ = include.Set(before); _ = pretty.Set(colors); nilMu.Unlock() }
	if err := include.Set(w.nilAwayScope); err != nil {
		restore()
		return nil, err
	}
	if err := pretty.Set("false"); err != nil {
		restore()
		return nil, err
	}
	return restore, nil
}

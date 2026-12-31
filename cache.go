package lintyrant

import (
	"crypto/sha256"
	"fmt"
	"go/types"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"

	"go.uber.org/nilaway"
	"golang.org/x/tools/go/packages"
)

// Cache keeps the latest successful analysis per root package in memory. The
// zero value is usable. Only enable it for analyzers deterministic on Go build
// inputs; encode all additional inputs and policy changes in Config.PolicyKey.
// Formatting, duplicate detection, vulnerability and external scans always run.
type Cache struct {
	mu   sync.Mutex
	last map[string]entry
}

type entry struct {
	key         [32]byte
	diagnostics []Diagnostic
}

type digests map[*packages.Package][32]byte

// Fold dependency digests into each importer before deciding what can be reused.
func (w *workspace) fingerprints(c Config, parsed *sync.Map) (digests, error) {
	hashes := digests{}
	for p := range packages.Postorder(w.pkgs) {
		var key strings.Builder
		fmt.Fprintf(&key, "%q %q %q %q %q %q %q %q %t %d %d", w.root, c.PolicyKey, c.Tags, p.ID,
			runtime.Version(), runtime.GOOS, runtime.GOARCH, p.Types.GoVersion(), c.Tests,
			p.TypesSizes.Sizeof(types.Typ[types.Int]), p.TypesSizes.Alignof(types.Typ[types.Int64]))
		for _, rule := range c.Analyzers {
			fmt.Fprintf(&key, " %q", rule.Name)
			if rule == nilaway.Analyzer {
				fmt.Fprintf(&key, " scope=%q", w.nilAwayScope)
			}
		}
		for _, file := range p.Syntax {
			raw, ok := parsed.Load(file)
			if !ok {
				return nil, fmt.Errorf("missing input for %s", p.ID)
			}
			fmt.Fprintf(&key, " %q:%x", p.Fset.File(file.Pos()).Name(), raw.([32]byte))
		}
		for _, path := range append(slices.Clone(p.OtherFiles), p.IgnoredFiles...) {
			b, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			fmt.Fprintf(&key, " %q:%x", path, sha256.Sum256(b))
		}
		for _, name := range slices.Sorted(maps.Keys(p.Imports)) {
			fmt.Fprintf(&key, " %q:%x", name, hashes[p.Imports[name]])
		}
		hashes[p] = sha256.Sum256([]byte(key.String()))
	}
	return hashes, nil
}

func (w *workspace) cached(c Config) ([]Diagnostic, error) {
	if w.keys == nil {
		return w.analyze(c.Analyzers)
	}
	cache := c.Cache
	missing := &workspace{root: w.root, nilAwayScope: w.nilAwayScope}
	ds := []Diagnostic{}
	cache.mu.Lock()
	for _, p := range w.pkgs {
		if hit, ok := cache.last[p.ID]; ok && hit.key == w.keys[p] {
			ds = append(ds, hit.diagnostics...)
		} else {
			missing.pkgs = append(missing.pkgs, p)
		}
	}
	cache.mu.Unlock()
	if len(missing.pkgs) == 0 {
		return ds, nil
	}
	byPackage, err := missing.analyzePackages(c.Analyzers)
	if err != nil {
		return nil, err
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.last == nil {
		cache.last = map[string]entry{}
	}
	for _, p := range missing.pkgs {
		findings := byPackage[p]
		cache.last[p.ID] = entry{w.keys[p], findings}
		ds = append(ds, findings...)
	}
	return ds, nil
}

// Package architecture provides configurable Go architecture and complexity checks.
package architecture

import (
	"fmt"
	"go/ast"
	"strconv"
	"strings"

	"github.com/uudashr/gocognit"
	"golang.org/x/tools/go/analysis"
)

func rule(name, doc string, check func(*analysis.Pass)) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name: name,
		Doc:  doc,
		Run: func(pass *analysis.Pass) (any, error) {
			check(pass)
			return nil, nil
		},
	}
}

func within(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// ForbidImport bans direct imports of path and its subpackages.
func ForbidImport(path string) *analysis.Analyzer {
	return rule(fmt.Sprintf("forbidimport_%x", path), "report forbidden imports", func(pass *analysis.Pass) {
		checkImports(pass, path, "forbidden import in %q: %q")
	})
}

// ForbidDependency bans direct imports from one package subtree into another.
func ForbidDependency(from, to string) *analysis.Analyzer {
	return rule(fmt.Sprintf("forbiddependency_%x_%x", from, to), "report forbidden dependencies", func(pass *analysis.Pass) {
		if within(pass.Pkg.Path(), from) {
			checkImports(pass, to, "forbidden dependency %q -> %q")
		}
	})
}

func checkImports(pass *analysis.Pass, prefix, format string) {
	for _, file := range pass.Files {
		for _, spec := range file.Imports {
			target := pass.TypesInfo.PkgNameOf(spec).Imported().Path()
			if within(target, prefix) {
				pass.ReportRangef(spec.Path, format, pass.Pkg.Path(), target)
			}
		}
	}
}

// ForbidAPI reports uses of symbol declared in pkg, regardless of import alias.
func ForbidAPI(pkg, symbol string) *analysis.Analyzer {
	return rule(fmt.Sprintf("forbidapi_%x_%x", pkg, symbol), "report forbidden API uses", func(pass *analysis.Pass) {
		for id, obj := range pass.TypesInfo.Uses {
			if obj.Name() != symbol || obj.Pkg() == nil || obj.Pkg().Path() != pkg {
				continue
			}
			// Members have no parent scope. Exclude local names and imports.
			if obj.Parent() == nil || obj.Parent() == obj.Pkg().Scope() {
				pass.ReportRangef(id, "forbidden API %s.%s", pkg, symbol)
			}
		}
	})
}

func limitName(rule string, max int) string {
	return rule + "_" + strings.ReplaceAll(strconv.Itoa(max), "-", "neg")
}

func functionRule(name, doc string, check func(*analysis.Pass, *ast.FuncDecl)) *analysis.Analyzer {
	return rule(name, doc, func(pass *analysis.Pass) {
		for _, file := range pass.Files {
			for _, decl := range file.Decls {
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Body != nil {
					check(pass, fn)
				}
			}
		}
	})
}

// FunctionLines limits the physical lines from func through the closing brace.
func FunctionLines(max int) *analysis.Analyzer {
	return functionRule(limitName("functionlines", max), "report long functions", func(pass *analysis.Pass, fn *ast.FuncDecl) {
		file := pass.Fset.File(fn.Pos())
		lines := file.PositionFor(fn.End(), false).Line - file.PositionFor(fn.Pos(), false).Line + 1
		if lines > max {
			pass.ReportRangef(fn.Name, "function %s has %d lines (max %d)", fn.Name, lines, max)
		}
	})
}

// Cognitive limits the gocognit score of each function or method.
func Cognitive(max int) *analysis.Analyzer {
	return functionRule(limitName("cognitive", max), "report high cognitive complexity", func(pass *analysis.Pass, fn *ast.FuncDecl) {
		if score := gocognit.Complexity(fn); score > max {
			pass.ReportRangef(fn.Name, "function %s has cognitive complexity %d (max %d)", fn.Name, score, max)
		}
	})
}

// FileLines limits physical lines, including comments and blank lines.
func FileLines(max int) *analysis.Analyzer {
	return rule(limitName("filelines", max), "report long files", func(pass *analysis.Pass) {
		for _, file := range pass.Files {
			if lines := pass.Fset.File(file.Pos()).LineCount(); lines > max {
				pass.Reportf(file.Pos(), "file has %d lines (max %d)", lines, max)
			}
		}
	})
}

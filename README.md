# Lintyrant

Go-only quality gate and SDK. A finding blocks the check, regardless of its age.
No baseline, no agent monitoring. Run on **trusted Go projects** with a matching
Go toolchain (Go 1.26 or newer). The CLI does not discover or execute policy scripts.

```sh
go build -o bin/lintyrant ./cmd/lintyrant
bin/lintyrant check -readonly -json ./...  # preview / CI
bin/lintyrant check ./...                  # writes formatting changes, then rechecks
bin/lintyrant check -h
```

By default, selected vet passes, Staticcheck SA checks, errcheck and NilAway
share a `go/analysis` graph. The CLI includes test variants; the SDK uses
`Tests: true` to request them. Go package patterns and build tags select a
single build, not every possible build. Run again with `-tags=prod` or other
required variants. A package import cycle fails package loading.

```sh
lintyrant check -cognitive=15 -function-lines=80 -file-lines=500 -duplicate-tokens=100 ./...
lintyrant check -forbid-dep=example.org/shop/domain:example.org/shop/http -forbid-api=os:Exit ./...
lintyrant check -vuln ./...              # reachable findings; -db=file:///... for a local Go vuln DB
lintyrant check -golangci ./...          # optional pinned golangci-lint compatibility check
```

The optional scans may access the network. They do not replace the native rules.
`-golangci` uses upstream v2.16.0 defaults (`--no-config`), not repository YAML.
It verifies the archive and cached executable on Linux/macOS amd64 and arm64.
Use Go 1.26 or 1.27 for this adapter; Go 1.28rc1 is not supported by that binary.
Native checks do not need that executable. Use explicit `-tags` rather than GOFLAGS.
Formatting only touches selected local, non-generated Go source. It does not infer
missing imports, rewrite ignored errors, or apply arbitrary analyzer suggestions.
Writes are per file, not an all-or-nothing transaction. Run in a clean checkout;
`-readonly` disables formatting writes, not Go tooling or cache activity.

For existing trusted golangci-lint projects, use the separate source adapter:

```sh
lintyrant audit -config quality/go.yml -require govet,gocritic ./...
lintyrant audit -json -vuln=. main.go     # defaults plus gofumpt, no fixes
lintyrant fmt -config quality/go.yml -check
lintyrant fmt -config quality/go.yml -- path/to/file.go
lintyrant fmt -stdin < main.go             # gofumpt, no project config
```

These commands use `go run` with a pinned golangci-lint revision and may download
modules. `audit` counts requested targets, not package variants. Use `-rules` to
invalidate cached ruleguard results when a rule changes. `-fixture` and `-prefix`
verify exact expected findings in a testdata file. `fmt` without a file list uses
Git's tracked and non-ignored untracked Go files. Unlike native `check`, it uses
the configured formatters in place, so review the config and work on a clean tree.

In Go, `audit.Project{Patterns: []string{"./..."}}.Run(ctx, dir, "")` runs the
same configured audit without linking the strict analyzer suite. Pass a package
pattern instead of `""` for vulnerability checks. Treat errors as incomplete
runs, even if some diagnostics are returned.

For repository-specific import policies, `boundary.Check` uses `go list` and a
caller-supplied `Allow(from, to string) bool` predicate. `TagSets` selects separate
builds; `TestImports` adds white-box imports and `Transitive` checks production
closure. `boundary.Local` gives the predicate paths relative to a package tree;
`boundary.Under` tests multiple subtrees. Keep policy in the consuming module.

Exit status for `check` and `audit`: **0** clean, **1** findings, **2** execution or input error.
`-json` emits one report for a started check (`packages`, `fixed`, `diagnostics`,
optional `error`). Positions refer to the post-format source for automatic checks.
Argument parsing errors go to stderr. Distinct rules may flag the same expression.

## SDK

See [the executable policy](examples/policy/main.go). Append custom
`*analysis.Analyzer` values to `lintyrant.Strict()`, or supply your own non-empty
list. `lintyrant.Check(ctx, config)` returns a report and an operational error;
use `report.ExitCode()` to check both findings and errors. SDK analyzers are
trusted Go code. Cancellation is checked between phases, not inside every analyzer.

Long-lived callers can reuse `Cache: new(lintyrant.Cache)` with a nonempty
`PolicyKey`. Change the key when policy, flags, environment or external inputs
change. Each run reloads packages and hashes syntax and dependencies. Only
native analyzer results are reused; this is not a persistent cross-process cache.
Exact duplicate detection compares complete function bodies as Go tokens, not
semantically equivalent programs.

```sh
go test -race ./...
go vet ./...
```

[MITNC-1.1](LICENSE), source-available. See [third-party notices](THIRD_PARTY_NOTICES.txt).

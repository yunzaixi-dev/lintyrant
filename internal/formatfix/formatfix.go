// Package formatfix applies formatting without resolving dependencies.
package formatfix

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/version"
	"io"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/tools/imports"
	"mvdan.cc/gofumpt/format"
)

// File previews or writes the formatting of the loader's source snapshot.
func File(root, path string, original []byte, lang string, write bool) (bool, error) {
	root = filepath.Clean(root)
	name, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsAbs(root) || !filepath.IsLocal(name) ||
		filepath.Ext(name) != ".go" || filepath.Clean(path) != path {
		return false, fmt.Errorf("not a Go file inside project: %s", path)
	}
	out, err := formatted(path, original, lang)
	if err != nil || bytes.Equal(out, original) {
		return false, err
	}
	if !write {
		return true, nil
	}
	if info, err := os.Lstat(root); err != nil || !info.IsDir() {
		return false, fmt.Errorf("not a project directory: %s", root)
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return false, err
	}
	defer func() { _ = r.Close() }()
	err = replace(r, name, original, out)
	return err == nil, err
}

func formatted(path string, src []byte, lang string) ([]byte, error) {
	if lang != "" && !version.IsValid(lang) {
		return nil, fmt.Errorf("invalid Go version: %q", lang)
	}
	f, err := parser.ParseFile(token.NewFileSet(), path, src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil || ast.IsGenerated(f) {
		return src, err
	}
	// Even FormatOnly sorts and collapses identical imports.
	seen := make(map[string]bool)
	for _, spec := range f.Imports {
		pkg, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, err
		}
		key := spec.Name.String() + " " + pkg
		if seen[key] {
			return nil, fmt.Errorf("duplicate import of %q", pkg)
		}
		seen[key] = true
	}
	out, err := imports.Process(path, src, &imports.Options{
		FormatOnly: true, Comments: true, TabIndent: true, TabWidth: 8,
	})
	if err != nil {
		return nil, err
	}
	// gofumpt unconditionally simplifies x[:len(x)] to x[:]. Without package
	// type information we cannot tell if len is shadowed; keep goimports here.
	for n := range ast.Preorder(f) {
		s, ok := n.(*ast.SliceExpr)
		if !ok || s.Max != nil {
			continue
		}
		call, ok := ast.Unparen(s.High).(*ast.CallExpr)
		if !ok {
			continue
		}
		if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok && id.Name == "len" {
			return out, nil
		}
	}
	return format.Source(out, format.Options{LangVersion: lang})
}

func replace(r *os.Root, name string, original, out []byte) error {
	for dir := filepath.Dir(name); dir != "."; dir = filepath.Dir(dir) {
		if info, err := r.Lstat(dir); err != nil || !info.IsDir() {
			return fmt.Errorf("unsafe parent directory: %s", dir)
		}
	}
	info, err := r.Lstat(name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o222 == 0 {
		return fmt.Errorf("not a writable regular file: %s", name)
	}
	tmp := filepath.Join(filepath.Dir(name), ".lintyrant-"+rand.Text())
	f, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = r.Remove(tmp) }()
	if _, err = f.Write(out); err == nil {
		err = f.Chmod(info.Mode().Perm())
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	// Recheck the snapshot as late as possible. Rename isn't a compare-and-swap.
	current, err := r.Open(name)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(current, int64(len(original))+1))
	latest, statErr := r.Lstat(name)
	defer func() { _ = current.Close() }()
	if statErr != nil {
		return statErr
	}
	if latest == nil {
		return fmt.Errorf("no metadata for %s", name)
	}
	single := singleLink(current, latest)
	if err != nil {
		return err
	}
	if !single {
		return fmt.Errorf("cannot verify single link: %s", name)
	}
	if !os.SameFile(info, latest) || latest.Mode() != info.Mode() || !bytes.Equal(data, original) {
		return fmt.Errorf("file changed since loading: %s", name)
	}
	return r.Rename(tmp, name)
}

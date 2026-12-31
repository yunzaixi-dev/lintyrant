package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"

	"github.com/yunzaixi-dev/lintyrant/internal/golangci"
)

func runFormat(ctx context.Context, args []string, out, logs io.Writer) int {
	flags := flag.NewFlagSet("lintyrant fmt", flag.ContinueOnError)
	flags.SetOutput(logs)
	config := flags.String("config", "", "golangci-lint configuration file")
	check := flags.Bool("check", false, "show diffs instead of writing files")
	stdin := flags.Bool("stdin", false, "format stdin with gofumpt, without a repository config")
	var files []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, files = args[:i], args[i+1:]
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *stdin && *config == "" && !*check && flags.NArg() == 0 && files == nil {
		cmd := golangci.Command(ctx, "fmt", "--no-config", "-E", "gofumpt", "--stdin")
		cmd.Stdin = os.Stdin
		return executeFormat(cmd, out, logs)
	}
	if *stdin || *config == "" || flags.NArg() != 0 {
		_, _ = fmt.Fprintln(logs, "usage: lintyrant fmt -config file [-check] [-- files...]")
		return 2
	}
	files, err := formatFiles(ctx, files)
	if err != nil {
		_, _ = fmt.Fprintln(logs, err)
		return 2
	}
	argv := []string{"fmt", "--config", *config}
	if *check {
		argv = append(argv, "--diff")
	}
	argv = append(argv, "--")
	cmd := golangci.Command(ctx, append(argv, files...)...)
	return executeFormat(cmd, out, logs)
}

func executeFormat(cmd *exec.Cmd, out, logs io.Writer) int {
	cmd.Stdout, cmd.Stderr = out, logs
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() > 0 {
			return exit.ExitCode()
		}
		_, _ = fmt.Fprintln(logs, err)
		return 2
	}
	return 0
}

// Only a nil list requests discovery. An empty staged list must never expand.
func formatFiles(ctx context.Context, files []string) ([]string, error) {
	discover := files == nil
	if discover {
		data, err := exec.CommandContext(ctx, "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "*.go").Output()
		if err != nil {
			return nil, fmt.Errorf("git ls-files: %w", err)
		}
		files = strings.Split(string(data), "\x00")
		files = files[:len(files)-1] // Git terminates every name with NUL.
	}
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	var selected []string
	for _, file := range files {
		if filepath.IsAbs(file) && filepath.Clean(file) == file {
			file, err = filepath.Rel(cwd, file)
			if err != nil {
				return nil, err
			}
		}
		regular, err := formatSource(file)
		if discover && (errors.Is(err, os.ErrNotExist) || err == nil && !regular) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !regular {
			return nil, fmt.Errorf("not a regular Go file: %q", file)
		}
		selected = append(selected, file)
	}
	if len(selected) == 0 {
		return nil, errors.New("expected regular Go files")
	}
	return selected, nil
}

func formatSource(file string) (bool, error) {
	// golangci strips every "..." before walking paths, even after --.
	if !filepath.IsLocal(file) || filepath.Ext(file) != ".go" || strings.Contains(file, "...") ||
		strings.Contains("/"+filepath.ToSlash(file), "/../") {
		return false, fmt.Errorf("unsafe Go source path: %q", file)
	}
	for dir := filepath.Dir(file); dir != "."; dir = filepath.Dir(dir) {
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return false, err
		}
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() {
		return false, err
	}
	single, err := formatSingleLink(info)
	if !single && err == nil {
		return false, fmt.Errorf("multiple hard links to Go file: %q", file)
	}
	return single, err
}

// The formatter writes in place. FileInfo.Sys has no portable link count;
// fail closed if the platform does not expose Nlink.
func formatSingleLink(info os.FileInfo) (bool, error) {
	stat := reflect.Indirect(reflect.ValueOf(info.Sys()))
	if stat.Kind() == reflect.Struct {
		n := stat.FieldByName("Nlink")
		switch {
		case n.CanUint():
			return n.Uint() == 1, nil
		case n.CanInt():
			return n.Int() == 1, nil
		}
	}
	return false, fmt.Errorf("cannot verify link count: %q", info.Name())
}

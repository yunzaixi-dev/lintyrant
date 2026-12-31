package golangci

import (
	"context"
	"os"
	"os/exec"
)

// Command builds the pinned source tool with the caller's Go toolchain. Unlike
// the prebuilt adapter it can handle newer compiler export data and project configs.
func Command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "go", append([]string{"run", "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.1-0.20261220152440-931ba6c72c94"}, args...)...)
	cmd.Env = append(os.Environ(), "GOFLAGS=-buildvcs=false", "GOPACKAGESDRIVER=off")
	return cmd
}

//go:build unix || js || wasip1

package formatfix

import (
	"os"
	"syscall"
)

// SingleLink reports whether the file has one link and whether Lstat can tell.
func SingleLink(info os.FileInfo) (single, known bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1, ok
}

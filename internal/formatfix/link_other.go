//go:build !windows

package formatfix

import (
	"os"
	"runtime"
)

func singleLink(_ *os.File, info os.FileInfo) bool {
	// The native writer remains disabled on WebAssembly.
	single, _ := SingleLink(info)
	return runtime.GOARCH != "wasm" && single
}

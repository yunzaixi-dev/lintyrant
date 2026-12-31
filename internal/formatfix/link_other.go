//go:build !unix && !windows

package formatfix

import "os"

// Fail closed where we cannot verify the link count.
func singleLink(*os.File, os.FileInfo) bool { return false }

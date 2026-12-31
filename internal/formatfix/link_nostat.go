//go:build !unix && !js && !wasip1

package formatfix

import "os"

// SingleLink fails closed without an open file handle.
func SingleLink(os.FileInfo) (single, known bool) { return false, false }

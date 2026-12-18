//go:build !windows

package fsperm

import (
	"fmt"
	"os"
)

func checkOwnerOnly(_ string, fi os.FileInfo) error {
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("mode %v grants group/other access", perm)
	}
	return nil
}

func makePrivateDir(path string) error { return os.Chmod(path, 0o700) }

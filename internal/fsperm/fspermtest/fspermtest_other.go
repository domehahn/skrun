//go:build !windows

package fspermtest

import "os"

func exposeToOthers(path string) error { return os.Chmod(path, 0o644) }

func makeOwnerOnly(path string) error { return os.Chmod(path, 0o600) }

//go:build !linux

package runtime

import "testing"

func isLinux() bool { return false }

func bwrapInvocation(t *testing.T, _ map[string]string) ([]string, []string, int) {
	t.Skip("bubblewrap backend is Linux only")
	return nil, nil, 0
}

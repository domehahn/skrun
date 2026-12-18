// Package fspermtest builds files that fail or pass fsperm.CheckOwnerOnly on every platform, for tests.
package fspermtest

import "testing"

// ExposeToOthers makes path accessible to principals other than its owner: mode 0644 on Unix; on Windows a DACL that also grants Everyone
// read access (os.Chmod on Windows only toggles the read-only attribute, so it cannot express this).
func ExposeToOthers(t testing.TB, path string) {
	t.Helper()
	if err := exposeToOthers(path); err != nil {
		t.Fatalf("expose %s: %v", path, err)
	}
}

// MakeOwnerOnly restores owner-only access: mode 0600 on Unix; on Windows a protected DACL that grants the current user full access only.
func MakeOwnerOnly(t testing.TB, path string) {
	t.Helper()
	if err := makeOwnerOnly(path); err != nil {
		t.Fatalf("restrict %s: %v", path, err)
	}
}

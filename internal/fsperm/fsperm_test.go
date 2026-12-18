package fsperm_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skrun/internal/fsperm"
	"github.com/domehahn/skrun/internal/fsperm/fspermtest"
)

func TestCheckOwnerOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	fspermtest.MakeOwnerOnly(t, p)
	if err := fsperm.CheckOwnerOnly(p); err != nil {
		t.Fatalf("an owner-only file was refused: %v", err)
	}
	fspermtest.ExposeToOthers(t, p)
	if err := fsperm.CheckOwnerOnly(p); err == nil || !strings.Contains(err.Error(), "group/other access") {
		t.Fatalf("a file others can read was accepted: %v", err)
	}
	fspermtest.MakeOwnerOnly(t, p)
	if err := fsperm.CheckOwnerOnly(p); err != nil {
		t.Fatalf("restored: %v", err)
	}
	if err := fsperm.CheckOwnerOnly(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("a missing file passed")
	}
}

// A file created inside a directory made private is itself owner-only (inherited on Windows, explicit mode on Unix).
func TestMakePrivateDir(t *testing.T) {
	d := filepath.Join(t.TempDir(), "priv")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fsperm.MakePrivateDir(d); err != nil {
		t.Fatal(err)
	}
	if err := fsperm.CheckOwnerOnly(d); err != nil {
		t.Fatalf("private dir: %v", err)
	}
	f := filepath.Join(d, "secret")
	if err := os.WriteFile(f, []byte("s"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := fsperm.CheckOwnerOnly(f); err != nil {
		t.Fatalf("file in a private dir: %v", err)
	}
}

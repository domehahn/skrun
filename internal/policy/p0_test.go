package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- S-18: package_digest / tree digest in the authorization ----

func TestAuthorizationCarriesPackageDigest(t *testing.T) {
	s := newSigner(t)
	pkg := "sha256:" + strings.Repeat("d", 64)
	a, err := VerifyAuthorizationV1(signAuthz(s, func(p map[string]any) { p["package_digest"] = pkg }), SingleKey(s.pub), "production", dig, "run-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if a.ArtifactDigest != dig || a.PackageDigest != pkg || a.AdmissionDigest() != pkg {
		t.Fatalf("artifact_digest is what skrun binds, package_digest what skgate keys consumption by: %+v", a)
	}
	plain, _ := VerifyAuthorizationV1(signAuthz(s, nil), SingleKey(s.pub), "production", dig, "run-1", now)
	if plain.AdmissionDigest() != dig {
		t.Fatal("without a package digest the admission digest is the artifact digest")
	}
	// skrun still binds the DIRECTORY digest: an authorization whose artifact_digest is the archive digest does not match a directory
	if _, err := VerifyAuthorizationV1(signAuthz(s, func(p map[string]any) { p["package_digest"] = pkg }), SingleKey(s.pub), "production", pkg, "run-1", now); err == nil {
		t.Fatal("the package digest was accepted as the directory binding")
	}
	if _, err := VerifyAuthorizationV1(signAuthz(s, func(p map[string]any) { p["package_digest"] = "sha256:xyz" }), SingleKey(s.pub), "production", dig, "run-1", now); err == nil {
		t.Fatal("malformed package_digest accepted")
	}
}

func TestDecisionAcceptsPackageDigest(t *testing.T) {
	s := newSigner(t)
	pkg := "sha256:" + strings.Repeat("d", 64)
	d, err := VerifyDecisionV1(sign(t, s, func(p map[string]any) { p["package_digest"] = pkg }), SingleKey(s.pub), "production", dig, now)
	if err != nil || d.PackageDigest != pkg || d.ArtifactDigest != dig {
		t.Fatalf("%v %+v", err, d)
	}
}

// ---- NEW-2: executable pins ----

func pinFor(t *testing.T) (ExecutablePin, string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "tool")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho v1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	resolved, _ := filepath.EvalSymlinks(bin)
	sum := sha256.Sum256([]byte("#!/bin/sh\necho v1\n"))
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return ExecutablePin{Command: "tool", Path: resolved, SHA256: "sha256:" + hex.EncodeToString(sum[:])}, dir
}

func TestPinCheck(t *testing.T) {
	pin, dir := pinFor(t)
	if got, err := pin.Check("tool"); err != nil || got != pin.Path {
		t.Fatalf("%v %s", err, got)
	}
	// LookPath resolves to something else: refused
	other := t.TempDir()
	_ = os.WriteFile(filepath.Join(other, "tool"), []byte("#!/bin/sh\necho evil\n"), 0o755)
	t.Setenv("PATH", other+string(os.PathListSeparator)+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, err := pin.Check("tool"); err == nil || !strings.Contains(err.Error(), "pins") {
		t.Fatalf("a different LookPath result was accepted: %v", err)
	}
	// the path check stands on its own (a pin without a digest)
	pathOnly := ExecutablePin{Command: "tool", Path: pin.Path}
	if _, err := pathOnly.Check("tool"); err == nil || !strings.Contains(err.Error(), "pins") {
		t.Fatalf("a different LookPath result was accepted by a path-only pin: %v", err)
	}
	// a symlink in PATH to the pinned binary is the same binary: the RESOLVED path is compared
	link := t.TempDir()
	if err := os.Symlink(pin.Path, filepath.Join(link, "tool")); err == nil {
		t.Setenv("PATH", link+string(os.PathListSeparator)+os.Getenv("PATH"))
		if _, err := pin.Check("tool"); err != nil {
			t.Fatalf("a symlink to the pinned binary must resolve to it: %v", err)
		}
	}
	// not found at all
	t.Setenv("PATH", t.TempDir())
	if _, err := pin.Check("tool"); err == nil {
		t.Fatal("an unresolvable command passed")
	}
}

func TestAuthorizationValidatesPins(t *testing.T) {
	s := newSigner(t)
	ok := map[string]any{"command": "echo", "path": "/bin/echo", "sha256": "sha256:" + strings.Repeat("a", 64)}
	a, err := VerifyAuthorizationV1(signAuthz(s, func(p map[string]any) { p["executables"] = []any{ok} }), SingleKey(s.pub), "production", dig, "run-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if pin, found := a.PinFor("/usr/bin/echo"); !found || pin.Path != "/bin/echo" {
		t.Fatalf("pin lookup is by basename: %+v %v", pin, found)
	}
	if _, found := a.PinFor("sleep"); found {
		t.Fatal("a pin for another command")
	}
	bad := map[string]map[string]any{
		"relative path":    {"command": "echo", "path": "bin/echo"},
		"unclean path":     {"command": "echo", "path": "/bin/../bin/echo"},
		"unknown command":  {"command": "rm", "path": "/bin/rm"},
		"malformed sha256": {"command": "echo", "path": "/bin/echo", "sha256": "abc"},
	}
	for name, pin := range bad {
		if _, err := VerifyAuthorizationV1(signAuthz(s, func(p map[string]any) { p["executables"] = []any{pin} }), SingleKey(s.pub), "production", dig, "run-1", now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := VerifyAuthorizationV1(signAuthz(s, func(p map[string]any) { p["executables"] = []any{ok, ok} }), SingleKey(s.pub), "production", dig, "run-1", now); err == nil {
		t.Error("duplicate pin accepted")
	}
	_ = time.Now
}

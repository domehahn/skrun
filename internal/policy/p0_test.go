package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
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

// exe is the file name exec.LookPath finds for command: on Windows only names with a PATHEXT extension are executables.
func exe(command string) string {
	if runtime.GOOS == "windows" {
		return command + ".exe"
	}
	return command
}

// hostAbs is an absolute, clean path on this host (a pin is validated with the host's path rules: "/bin/echo" is not absolute on Windows).
func hostAbs(elem ...string) string {
	root := "/"
	if runtime.GOOS == "windows" {
		root = `C:\`
	}
	return filepath.Join(append([]string{root}, elem...)...)
}

func pinFor(t *testing.T) (ExecutablePin, string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, exe("tool"))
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
	_ = os.WriteFile(filepath.Join(other, exe("tool")), []byte("#!/bin/sh\necho evil\n"), 0o755)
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
	if err := os.Symlink(pin.Path, filepath.Join(link, exe("tool"))); err == nil {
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
	echoPath := hostAbs("bin", "echo")
	ok := map[string]any{"command": "echo", "path": echoPath, "sha256": "sha256:" + strings.Repeat("a", 64)}
	a, err := VerifyAuthorizationV1(signAuthz(s, func(p map[string]any) { p["executables"] = []any{ok} }), SingleKey(s.pub), "production", dig, "run-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if pin, found := a.PinFor(hostAbs("usr", "bin", "echo")); !found || pin.Path != echoPath {
		t.Fatalf("pin lookup is by basename: %+v %v", pin, found)
	}
	if _, found := a.PinFor("sleep"); found {
		t.Fatal("a pin for another command")
	}
	bad := map[string]map[string]any{
		"relative path":    {"command": "echo", "path": filepath.Join("bin", "echo")},
		"unclean path":     {"command": "echo", "path": hostAbs("bin") + string(filepath.Separator) + ".." + string(filepath.Separator) + filepath.Join("bin", "echo")},
		"unknown command":  {"command": "rm", "path": hostAbs("bin", "rm")},
		"malformed sha256": {"command": "echo", "path": echoPath, "sha256": "abc"},
	}
	if runtime.GOOS == "windows" {
		// a pin is checked with the host's rules: a POSIX path names no file on Windows (it is drive-relative, not absolute)
		bad["posix path on windows"] = map[string]any{"command": "echo", "path": "/bin/echo"}
		bad["drive-relative path"] = map[string]any{"command": "echo", "path": `C:bin\echo`}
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

package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/domehahn/skrun/internal/policy"
)

func digestOf(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// exeName is the file name exec.LookPath finds for command: on Windows only names with a PATHEXT extension are executables, so a planted
// "echo" without one would never be found and the poisoning would not be exercised.
func exeName(command string) string {
	if goruntime.GOOS == "windows" {
		return command + ".exe"
	}
	return command
}

func runEcho(t *testing.T, pin *policy.ExecutablePin, production, allowUnpinned bool) (string, error) {
	t.Helper()
	artDir := t.TempDir()
	pol := defaultTestPolicy(artDir)
	pol.AllowedCommands = []string{"echo"}
	rc, err := Execute(Request{Policy: pol, Workspace: t.TempDir(), ArtifactDir: artDir, Command: "echo", Args: []string{"pinned"}, Pin: pin, Production: production, AllowUnpinned: allowUnpinned, CaptureOutput: true})
	return rc.Stdout, err
}

func TestExecutablePin(t *testing.T) {
	real, err := policy.ResolveCommand("echo")
	if err != nil {
		t.Skip("no echo on PATH")
	}
	good := policy.ExecutablePin{Command: "echo", Path: real, SHA256: digestOf(t, real)}

	// the matching pin runs (non-production backend: the pin is checked in every mode where one is given)
	if out, err := runEcho(t, &good, false, false); err != nil || !strings.Contains(out, "pinned") {
		t.Fatalf("matching pin: %v %q", err, out)
	}

	cases := map[string]policy.ExecutablePin{
		"another path":                {Command: "echo", Path: filepath.Join(t.TempDir(), "echo"), SHA256: good.SHA256},
		"another digest":              {Command: "echo", Path: real, SHA256: "sha256:" + strings.Repeat("0", 64)},
		"path only, but another path": {Command: "echo", Path: "/bin/sh"},
	}
	for name, pin := range cases {
		pin := pin
		if out, err := runEcho(t, &pin, false, false); err == nil || strings.Contains(out, "pinned") {
			t.Errorf("%s: ran (err=%v out=%q)", name, err, out)
		}
	}
	// without a digest the resolved path alone is checked
	pathOnly := policy.ExecutablePin{Command: "echo", Path: real}
	if _, err := runEcho(t, &pathOnly, false, false); err != nil {
		t.Fatalf("path-only pin: %v", err)
	}
}

// A binary earlier on PATH that is not the pinned one (PATH poisoning, or LookPath returning another result than at issuance) is refused.
func TestExecutablePinRefusesAPoisonedPath(t *testing.T) {
	real, err := policy.ResolveCommand("echo")
	if err != nil {
		t.Skip("no echo on PATH")
	}
	pin := policy.ExecutablePin{Command: "echo", Path: real, SHA256: digestOf(t, real)}
	evil := t.TempDir()
	if err := os.WriteFile(filepath.Join(evil, exeName("echo")), []byte("#!/bin/sh\necho pwned\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", evil+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := runEcho(t, &pin, false, false)
	if err == nil || strings.Contains(out, "pwned") || !strings.Contains(err.Error(), "pins") {
		t.Fatalf("poisoned PATH was not refused: err=%v out=%q", err, out)
	}
}

// A pinned binary whose content changed after issuance is refused even though its path is unchanged.
func TestExecutablePinRefusesAReplacedBinary(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, exeName("tool"))
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho v1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	resolved, _ := filepath.EvalSymlinks(bin)
	pin := policy.ExecutablePin{Command: "tool", Path: resolved, SHA256: digestOf(t, resolved)}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	if _, err := pin.Check("tool"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho v2-evil\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := pin.Check("tool"); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("replaced binary accepted: %v", err)
	}
}

func TestProductionWithoutAPinIsRefusedUnlessOverridden(t *testing.T) {
	if _, err := selectBackend(true); err != nil {
		t.Skip("no production backend on this host")
	}
	if out, err := runEcho(t, nil, true, false); err == nil || strings.Contains(out, "pinned") || !strings.Contains(err.Error(), "executable pin") {
		t.Fatalf("an unpinned production run was not refused: err=%v out=%q", err, out)
	}
	if out, err := runEcho(t, nil, true, true); err != nil || !strings.Contains(out, "pinned") {
		t.Fatalf("explicit override: %v %q", err, out)
	}
}

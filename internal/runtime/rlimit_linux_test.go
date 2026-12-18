//go:build linux

package runtime

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/domehahn/skrun/internal/artifact"
	"github.com/domehahn/skrun/internal/policy"
	"github.com/domehahn/skrun/internal/receipt"
)

// These tests need a working bubblewrap and util-linux prlimit (the Linux container of the PR: bubblewrap needs seccomp/apparmor unconfined and
// CAP_SYS_ADMIN). They are skipped, loudly, only where bwrap cannot create its namespaces at all.
func requireSandbox(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("SKIPPED: bubblewrap not installed")
	}
	probe := []string{"--unshare-all", "--ro-bind", "/usr", "/usr", "--ro-bind", "/bin", "/bin", "--ro-bind", "/lib", "/lib", "--proc", "/proc"}
	if _, err := os.Stat("/lib64"); err == nil { // the dynamic loader lives here on x86-64; without it the probe fails on a working bwrap
		probe = append(probe, "--ro-bind", "/lib64", "/lib64")
	}
	if out, err := exec.Command("bwrap", append(probe, "--", "/bin/true")...).CombinedOutput(); err != nil {
		t.Skipf("SKIPPED: bubblewrap cannot start a sandbox here (needs seccomp/apparmor unconfined and SYS_ADMIN in a container): %v %s", err, out)
	}
	if _, err := exec.LookPath("prlimit"); err != nil {
		t.Fatal("prlimit (util-linux) is required for the resource limits")
	}
}

func runLimited(t *testing.T, limits *policy.ResourceLimits, script string) (receipt.Receipt, error) {
	t.Helper()
	art, ws := t.TempDir(), t.TempDir()
	if err := os.WriteFile(art+"/SKILL.md", []byte("# x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := artifact.DigestDirectory(art)
	if err != nil {
		t.Fatal(err)
	}
	sh, _ := exec.LookPath("sh")
	return Execute(Request{
		Policy:      policy.Policy{SchemaVersion: "1.0.0", ArtifactDigest: d, AllowedCommands: []string{"sh"}, AllowedSecrets: []string{}, TimeoutSeconds: 20, MaxOutputBytes: 1 << 16, ResourceLimits: limits},
		ArtifactDir: art, Workspace: ws, Command: sh, Args: []string{"-c", script}, Production: true, AllowUnpinned: true, CaptureOutput: true,
	})
}

// Before the fix ANY resource_limits made every Linux run fail ("bwrap: Unknown option --rlimit-as"). With limits the command now runs, and the
// limits are really enforced inside the sandbox.
func TestResourceLimitsDoNotBreakTheRunAndAreVisibleInsideTheSandbox(t *testing.T) {
	requireSandbox(t)
	rc, err := runLimited(t, &policy.ResourceLimits{MaxMemoryMB: 512, MaxPIDs: 200, MaxFDs: 77, MaxCPUSeconds: 9}, `ulimit -n; grep -E "Max (address space|cpu time|open files)" /proc/self/limits`)
	if err != nil || rc.Result != "SUCCESS" {
		t.Fatalf("a run with resource_limits failed: %v %+v", err, rc)
	}
	for _, want := range []string{"77", "536870912", "9"} {
		if !strings.Contains(rc.Stdout, want) {
			t.Errorf("limit %s not visible inside the sandbox:\n%s", want, rc.Stdout)
		}
	}
}

func TestOpenFilesLimitIsEnforced(t *testing.T) {
	requireSandbox(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("SKIPPED: python3 not installed")
	}
	open := `python3 -c "
import os
fds = []
try:
    for i in range(200):
        fds.append(os.open('/dev/null', os.O_RDONLY))
    print('all-opened')
except OSError:
    print('refused-at-%d' % len(fds))
"`
	if rc, err := runLimited(t, nil, open); err != nil || !strings.Contains(rc.Stdout, "all-opened") {
		t.Fatalf("control run without a limit: %v %q", err, rc.Stdout)
	}
	rc, err := runLimited(t, &policy.ResourceLimits{MaxFDs: 32}, open)
	if err != nil {
		t.Fatal(err, rc.Stderr)
	}
	if !strings.Contains(rc.Stdout, "refused-at-") || strings.Contains(rc.Stdout, "all-opened") {
		t.Fatalf("the open-file limit did not stop the process: %q", rc.Stdout)
	}
}

func TestMemoryLimitIsEnforced(t *testing.T) {
	requireSandbox(t)
	py, perr := exec.LookPath("python3")
	if perr != nil {
		t.Skip("SKIPPED: python3 not installed")
	}
	_ = py
	alloc := `python3 -c "
b = bytearray(400*1024*1024)
print('allocated')
" 2>&1`
	// without a limit the allocation works
	if rc, err := runLimited(t, nil, alloc); err != nil || !strings.Contains(rc.Stdout, "allocated") {
		t.Fatalf("control run without a limit: %v %q", err, rc.Stdout)
	}
	rc, _ := runLimited(t, &policy.ResourceLimits{MaxMemoryMB: 128}, alloc)
	if strings.Contains(rc.Stdout, "allocated") || !strings.Contains(rc.Stdout, "MemoryError") {
		t.Fatalf("a 400 MB allocation succeeded under a 128 MB limit: %q", rc.Stdout)
	}
}

func TestCPULimitKillsABusyLoop(t *testing.T) {
	requireSandbox(t)
	rc, _ := runLimited(t, &policy.ResourceLimits{MaxCPUSeconds: 1}, `while :; do :; done`)
	if rc.Result == "SUCCESS" || rc.TimedOut {
		t.Fatalf("the CPU limit did not stop the loop (result=%s timed_out=%v)", rc.Result, rc.TimedOut)
	}
}

// A missing prlimit must refuse the run, not run it unlimited.
func TestMissingPrlimitFailsClosed(t *testing.T) {
	requireSandbox(t)
	t.Setenv("PATH", "/nonexistent")
	art, ws := t.TempDir(), t.TempDir()
	_ = os.WriteFile(art+"/SKILL.md", []byte("# x\n"), 0o600)
	d, _ := artifact.DigestDirectory(art)
	bw, _ := exec.LookPath("bwrap")
	_ = bw
	rc, err := Execute(Request{
		Policy:      policy.Policy{SchemaVersion: "1.0.0", ArtifactDigest: d, AllowedCommands: []string{"sh"}, AllowedSecrets: []string{}, TimeoutSeconds: 5, MaxOutputBytes: 1024, ResourceLimits: &policy.ResourceLimits{MaxMemoryMB: 64}},
		ArtifactDir: art, Workspace: ws, Command: "/bin/sh", Args: []string{"-c", "echo ran"}, Production: true, AllowUnpinned: true,
	})
	if err == nil && strings.Contains(rc.Stdout, "ran") {
		t.Fatal("the command ran although prlimit was not available")
	}
}

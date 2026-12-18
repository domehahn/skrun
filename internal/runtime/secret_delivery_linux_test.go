//go:build linux

package runtime

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func isLinux() bool { return true }

// bwrapInvocation builds (but does not start) the bubblewrap command for a run with the given secrets.
func bwrapInvocation(t *testing.T, secrets map[string]string) (args, env []string, files int) {
	t.Helper()
	art := t.TempDir()
	pol := defaultTestPolicy(art)
	for n := range secrets {
		pol.AllowedSecrets = append(pol.AllowedSecrets, n)
	}
	cmd, feed, err := bubblewrapBackend{path: "/usr/bin/bwrap"}.command(context.Background(), Request{Policy: pol, ArtifactDir: art, Workspace: t.TempDir(), Command: "/bin/sh", Secrets: secrets})
	if err != nil {
		t.Fatal(err)
	}
	feed(false)
	return cmd.Args, cmd.Env, len(cmd.ExtraFiles)
}

// WP4 / plan N23: with a real bubblewrap sandbox, the secret reaches the sandboxed process (as a 0400 tmpfs file) while no process on the host
// carries it in /proc/<pid>/cmdline, and neither bwrap nor the sandboxed processes carry it in /proc/<pid>/environ.
func TestSecretNeverInProcCmdlineOfTheSandbox(t *testing.T) {
	requireSandbox(t)
	secret := randomSecret(t)
	art := t.TempDir()
	pol := defaultTestPolicy(art)
	pol.AllowedSecrets = []string{"API_TOKEN"}
	pol.AllowedCommands = []string{"sh"}
	pol.MaxOutputBytes = 4096
	pol.TimeoutSeconds = 20
	ws := t.TempDir()
	type res struct {
		out string
		err error
	}
	done := make(chan res, 1)
	go func() {
		rc, err := Execute(Request{Policy: pol, Workspace: ws, ArtifactDir: art, Command: "/bin/sh", Production: true, AllowUnpinned: true, CaptureOutput: true,
			Args:    []string{"-c", `cat "$API_TOKEN_FILE"; echo; stat -c %a "$API_TOKEN_FILE"; df -T /run/secrets | tail -1 | tr -s ' ' | cut -d' ' -f2; sleep 2`},
			Secrets: map[string]string{"API_TOKEN": secret}})
		done <- res{rc.Stdout, err}
	}()
	scanned, sawSandbox := 0, false
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		entries, _ := os.ReadDir("/proc")
		for _, e := range entries {
			if _, err := strconv.Atoi(e.Name()); err != nil {
				continue
			}
			cmdline, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
			if err != nil {
				continue
			}
			scanned++
			if bytes.Contains(cmdline, []byte(secret)) {
				t.Fatalf("the secret is in /proc/%s/cmdline: %q", e.Name(), cmdline)
			}
			if bytes.Contains(cmdline, []byte("API_TOKEN_FILE")) || bytes.HasPrefix(cmdline, []byte("/bin/sh\x00-c\x00cat")) {
				sawSandbox = true
				if environ, err := os.ReadFile(filepath.Join("/proc", e.Name(), "environ")); err == nil && bytes.Contains(environ, []byte(secret)) {
					t.Fatalf("the secret is in /proc/%s/environ", e.Name())
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	r := <-done
	if r.err != nil {
		t.Fatalf("sandboxed run failed: %v\n%s", r.err, r.out)
	}
	lines := strings.Split(strings.TrimSpace(r.out), "\n")
	if len(lines) < 3 || lines[0] != secret || lines[1] != "400" || lines[2] != "tmpfs" {
		t.Fatalf("the sandbox did not see the secret as a 0400 tmpfs file: %q", r.out)
	}
	if !sawSandbox {
		t.Fatal("the scan never saw the sandbox processes: the /proc check proved nothing")
	}
	t.Logf("scanned %d /proc/<pid>/cmdline entries while the sandbox ran: no secret", scanned)
}

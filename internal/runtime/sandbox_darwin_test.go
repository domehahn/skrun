//go:build darwin

package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skrun/internal/artifact"
	"github.com/domehahn/skrun/internal/policy"
)

// These tests run a REAL /bin/sh under the REAL Seatbelt backend (`sandbox-exec`). Shell builtins do the file access, so each outcome is the
// sandbox's decision, not the decision of another binary. Every "denied" assertion is paired with a control: the same access, performed by the
// test process itself, succeeds, so a denial cannot be an artifact of a missing file.

type sandboxRun struct {
	artDir, workspace string
	writeWorkspace    bool
}

// probe runs `sh -c script` in the sandbox and returns stdout.
func (s sandboxRun) probe(t *testing.T, script string) string {
	t.Helper()
	if _, err := selectBackend(true); err != nil {
		t.Skip("no production sandbox on this host:", err)
	}
	d, err := artifact.DigestDirectory(s.artDir)
	if err != nil {
		t.Fatal(err)
	}
	pol := policy.Policy{SchemaVersion: "1.0.0", ArtifactDigest: d, AllowedCommands: []string{"dash"}, AllowWorkspaceWrite: s.writeWorkspace, TimeoutSeconds: 20, MaxOutputBytes: 1 << 16}
	rc, err := Execute(Request{Policy: pol, Workspace: s.workspace, ArtifactDir: s.artDir, Command: "dash", Args: []string{"-c", script}, Production: true, AllowUnpinned: true, CaptureOutput: true})
	if err != nil {
		t.Fatalf("sandboxed dash failed: %v\nstdout=%q stderr=%q", err, rc.Stdout, rc.Stderr)
	}
	return rc.Stdout
}

// tryRead / tryWrite are shell snippets that print OK or DENIED.
func tryRead(path string) string {
	return fmt.Sprintf(`{ read -r _l < %q; } 2>/dev/null && echo "R:OK" || echo "R:DENIED"; `, path)
}
func tryWrite(path string) string {
	return fmt.Sprintf(`{ echo x > %q; } 2>/dev/null && echo "W:OK" || echo "W:DENIED"; `, path)
}

func newSandboxRun(t *testing.T) sandboxRun {
	t.Helper()
	art, ws := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(art, "SKILL.md"), []byte("artifact content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "in.txt"), []byte("workspace content\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return sandboxRun{artDir: art, workspace: ws}
}

func hostCanRead(p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func TestSeatbeltAllowsWhatTheRuntimeNeeds(t *testing.T) {
	s := newSandboxRun(t)
	// The artifact is read from the snapshot skrun materializes (its path is not the original directory), so the shape test pins that rule;
	// here the workspace, the working directory of the run, must stay readable.
	out := s.probe(t, `{ read -r _l < in.txt; } 2>/dev/null && echo "cwd:OK" || echo "cwd:DENIED"; echo ran`)
	if !strings.Contains(out, "ran") || strings.Contains(out, "DENIED") || !strings.Contains(out, "cwd:OK") {
		t.Fatalf("the workspace must stay readable: %q", out)
	}
}

func TestSeatbeltCannotWriteOutsideWorkspaceAndPrivateTemp(t *testing.T) {
	s := newSandboxRun(t)
	marker := fmt.Sprintf("skrun-escape-%d", os.Getpid())
	targets := []string{"/tmp/" + marker, "/private/tmp/" + marker, filepath.Join(os.TempDir(), marker)}
	if home, err := os.UserHomeDir(); err == nil {
		targets = append(targets, filepath.Join(home, marker))
	}
	var script string
	for _, p := range targets {
		script += tryWrite(p)
	}
	script += tryWrite(filepath.Join(s.artDir, "evil")) // the artifact is read-only
	out := s.probe(t, script+tryWrite("rel-evil"))      // relative: the working directory is the (read-only) workspace
	for _, p := range targets {
		_ = os.Remove(p) // never leave a canary behind, whatever happened
	}
	if n := strings.Count(out, "W:DENIED"); n != len(targets)+2 || strings.Contains(out, "W:OK") {
		t.Fatalf("writes outside the private temp dir succeeded with allow_workspace_write=false: %q", out)
	}
	for _, p := range targets {
		if _, err := os.Stat(p); err == nil {
			t.Fatalf("%s was created by the sandboxed process", p)
		}
	}
	// control: the host itself can write there, so the denials above were the sandbox
	if err := os.WriteFile("/tmp/"+marker, []byte("x"), 0o600); err != nil {
		t.Fatalf("control write failed: %v", err)
	}
	_ = os.Remove("/tmp/" + marker)
}

func TestSeatbeltWorkspaceWriteOnlyWhenAllowed(t *testing.T) {
	s := newSandboxRun(t)
	s.writeWorkspace = true
	out := s.probe(t, tryWrite("out.txt")+tryWrite("/tmp/skrun-escape-ws")+tryWrite(filepath.Join(s.artDir, "evil")))
	_ = os.Remove("/tmp/skrun-escape-ws")
	if !strings.HasPrefix(out, "W:OK") || strings.Count(out, "W:DENIED") != 2 {
		t.Fatalf("allow_workspace_write=true must open the workspace and nothing else: %q", out)
	}
	if _, err := os.Stat(filepath.Join(s.workspace, "out.txt")); err != nil {
		t.Fatalf("the allowed workspace write did not happen: %v", err)
	}
}

func TestSeatbeltPrivateTempIsWritableAndGoneAfterwards(t *testing.T) {
	s := newSandboxRun(t)
	out := s.probe(t, `d="$TMPDIR"; case "$d" in */skrun-run-*) echo "tmp:skrun";; *) echo "tmp:other:$d";; esac; `+
		`{ echo x > "$d/scratch"; } 2>/dev/null && echo "W:OK" || echo "W:DENIED"; echo "$d"`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || lines[0] != "tmp:skrun" || lines[1] != "W:OK" {
		t.Fatalf("per-run private temp dir: %q", out)
	}
	if _, err := os.Stat(lines[2]); !os.IsNotExist(err) {
		t.Fatalf("the per-run temp dir %s was not removed after the run (%v)", lines[2], err)
	}
}

func TestSeatbeltCannotReadHostSecrets(t *testing.T) {
	s := newSandboxRun(t)
	type probe struct{ name, path string }
	var probes []probe

	// a canary in the user's home (under /Users)
	if home, err := os.UserHomeDir(); err == nil && strings.HasPrefix(home, "/Users/") {
		canary := filepath.Join(home, fmt.Sprintf(".skrun-canary-%d", os.Getpid()))
		if err := os.WriteFile(canary, []byte("secret\n"), 0o600); err == nil {
			defer os.Remove(canary)
			probes = append(probes, probe{"/Users canary", canary})
		}
	}
	// files that exist and are readable by an ordinary user on a stock macOS; only those present are probed
	for _, c := range []string{"/private/var/db/.AppleSetupDone", "/private/var/db/timezone/zoneinfo/UTC", "/private/var/db/dslocal/nodes/Default/users/root.plist",
		"/Library/Preferences/SystemConfiguration/preferences.plist", "/Library/Preferences/com.apple.loginwindow.plist", "/private/etc/hosts", "/private/etc/passwd"} {
		if hostCanRead(c) {
			probes = append(probes, probe{c, c})
		}
	}
	// a file in the (other) temp area outside the per-run directory
	// spelled with the RESOLVED path (/private/var/folders/...): a symlinked spelling would be denied for lack of a readlink right, which proves nothing
	other := filepath.Join(os.TempDir(), fmt.Sprintf("skrun-other-%d", os.Getpid()))
	if err := os.WriteFile(other, []byte("x\n"), 0o600); err == nil {
		defer os.Remove(other)
		if resolved, err := filepath.EvalSymlinks(other); err == nil {
			probes = append(probes, probe{"another file in the user temp dir", resolved})
		}
	}
	if len(probes) == 0 {
		t.Skip("no readable host canary available")
	}
	var script string
	for _, p := range probes {
		if !hostCanRead(p.path) {
			t.Fatalf("control failed: the host cannot read %s", p.path)
		}
		script += tryRead(p.path)
	}
	out := s.probe(t, script)
	if strings.Count(out, "R:DENIED") != len(probes) || strings.Contains(out, "R:OK") {
		var names []string
		for _, p := range probes {
			names = append(names, p.name)
		}
		t.Fatalf("a sandboxed process read host files (%v): %q", names, out)
	}
	t.Logf("denied %d host reads: %v", len(probes), probes)
}

// The profile is the contract; pin its shape so a later "convenience" edit that reopens /tmp, /private/var or /Library fails here even on a
// host where the files above do not exist.
func TestSeatbeltProfileShape(t *testing.T) {
	req := Request{Policy: policy.Policy{AllowWorkspaceWrite: false}, TempDir: "/private/var/folders/xx/T/skrun-run-1"}
	prof := seatbeltProfile(req, "/art", "/ws", "/bin/echo")
	for _, bad := range []string{`"/tmp"`, `"/private/tmp"`, `"/private/var"`, `"/Library"`, `"/Users`, `(subpath "/usr")`, `(subpath "/private")`, "(allow file-write* (subpath \"/ws\"))"} {
		if strings.Contains(prof, bad) {
			t.Errorf("profile contains %s:\n%s", bad, prof)
		}
	}
	for _, want := range []string{`(deny default)`, `(deny network*)`, `(allow process-exec (literal "/bin/echo"))`, `(subpath "/private/var/folders/xx/T/skrun-run-1")`, `(subpath "/art")`} {
		if !strings.Contains(prof, want) {
			t.Errorf("profile lacks %s", want)
		}
	}
	req.Policy.AllowWorkspaceWrite, req.Policy.AllowNetwork = true, true
	prof = seatbeltProfile(req, "/art", "/ws", "/bin/echo")
	if !strings.Contains(prof, `(allow file-write* (subpath "/ws"))`) || !strings.Contains(prof, "(allow network*)") {
		t.Errorf("allowed workspace write / network missing:\n%s", prof)
	}
}

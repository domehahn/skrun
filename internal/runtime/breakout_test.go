package runtime

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/domehahn/skrun/internal/artifact"
	"github.com/domehahn/skrun/internal/policy"
)

// withSkill gives an artifact directory its SKILL.md: an empty tree has no tree digest (skillspec docs/tree-digest.md §4.5).
func withSkill(artDir string) string {
	if _, err := os.Stat(filepath.Join(artDir, "SKILL.md")); err != nil {
		_ = os.WriteFile(filepath.Join(artDir, "SKILL.md"), []byte("# test skill\n"), 0o600)
	}
	return artDir
}

func defaultTestPolicy(artDir string) policy.Policy {
	d, _ := artifact.DigestDirectory(withSkill(artDir))
	return policy.Policy{
		SchemaVersion:   "1.0.0",
		ArtifactDigest:  d,
		AllowedCommands: []string{"echo", "sh", "bash"},
		TimeoutSeconds:  5,
		MaxOutputBytes:  1024,
	}
}

func TestBreakout_SymlinkRejection(t *testing.T) {
	dir := t.TempDir()
	targetFile := filepath.Join(dir, "real_file.txt")
	_ = os.WriteFile(targetFile, []byte("hello"), 0o600)
	symlinkPath := filepath.Join(dir, "symlink_file.txt")

	if err := os.Symlink(targetFile, symlinkPath); err != nil {
		t.Skip("symlinks not supported on this platform/user environment")
	}

	_, err := artifact.DigestDirectory(dir)
	if err == nil {
		t.Fatal("expected symlink in artifact directory to be rejected")
	}
}

func TestBreakout_PathTraversalCommandDenial(t *testing.T) {
	artDir := t.TempDir()
	pol := defaultTestPolicy(artDir)
	pol.AllowedCommands = []string{"echo"}

	// Attempt path traversal command injection like "../../bin/sh"
	rc, err := Execute(Request{
		Policy:      pol,
		Workspace:   t.TempDir(),
		ArtifactDir: artDir,
		Command:     "../../bin/sh",
		Args:        []string{"-c", "id"},
	})

	if err == nil {
		t.Fatal("expected execution failure for path traversal command")
	}
	if len(rc.DeniedActions) == 0 {
		t.Fatal("expected denied actions in receipt for path traversal command attempt")
	}
}

func TestBreakout_AmbientSecretIsolation(t *testing.T) {
	artDir := t.TempDir()
	pol := defaultTestPolicy(artDir)
	pol.AllowedSecrets = []string{"MY_ALLOWED_SECRET"}

	t.Setenv("SENSITIVE_API_KEY", "super-secret-12345")
	t.Setenv("SKRUN_SECRET_MY_ALLOWED_SECRET", "allowed-val-999")

	env := filteredEnv(pol)
	envMap := make(map[string]string)
	for _, e := range env {
		kv := stringsSplit2(e, "=")
		if len(kv) == 2 {
			envMap[kv[0]] = kv[1]
		}
	}

	if _, found := envMap["SENSITIVE_API_KEY"]; found {
		t.Fatal("ambient SENSITIVE_API_KEY leaked into sandbox environment!")
	}

	// WP4: the runtime never reads ambient SKRUN_SECRET_* and never puts a secret VALUE into the environment. Allowed secrets reach the sandbox
	// as files (Request.Secrets, see secret_delivery_test.go); this assertion used to require the value in the environment.
	for k, v := range envMap {
		if v == "allowed-val-999" || k == "MY_ALLOWED_SECRET" {
			t.Fatalf("a secret value leaked into the sandbox environment: %s", k)
		}
	}
}

func TestBreakout_SignedReceiptVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	artDir := t.TempDir()
	pol := defaultTestPolicy(artDir)
	pol.AllowedCommands = []string{"echo"}

	rc, err := Execute(Request{
		Policy:      pol,
		Workspace:   t.TempDir(),
		ArtifactDir: artDir,
		Command:     "echo",
		Args:        []string{"hello"},
		SignKey:     priv,
	})

	if err != nil {
		t.Fatalf("execution failed: %v", err)
	}

	if err := rc.Verify(pub); err != nil {
		t.Fatalf("receipt verification failed: %v", err)
	}

	// Modify receipt output to test tampering detection
	tampered := rc
	tampered.Stdout = "hacked output"
	if err := tampered.Verify(pub); err == nil {
		t.Fatal("expected verification error on tampered receipt")
	}
}

func TestBreakout_TimeoutEnforcement(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping timeout test in short mode")
	}

	artDir := t.TempDir()
	pol := defaultTestPolicy(artDir)
	pol.AllowedCommands = []string{"sleep"}
	pol.TimeoutSeconds = 1

	start := time.Now()
	rc, err := Execute(Request{
		Policy:      pol,
		Workspace:   t.TempDir(),
		ArtifactDir: artDir,
		Command:     "sleep",
		Args:        []string{"10"},
	})

	elapsed := time.Since(start)
	if elapsed > 4*time.Second {
		t.Fatalf("timeout enforcement took too long: %v", elapsed)
	}

	if !rc.TimedOut {
		t.Fatalf("expected receipt to mark TimedOut=true, got rc=%+v err=%v", rc, err)
	}
}

func TestBreakout_OutputDigestSecurity(t *testing.T) {
	artDir := t.TempDir()
	pol := defaultTestPolicy(artDir)
	pol.AllowedCommands = []string{"echo"}

	// When Production=true and CaptureOutput=false, raw Stdout should be omitted but StdoutDigest populated
	rc, err := Execute(Request{
		Policy:        pol,
		Workspace:     t.TempDir(),
		ArtifactDir:   artDir,
		Command:       "echo",
		Args:          []string{"secret_token_data"},
		Production:    true,
		AllowUnpinned: true,
		CaptureOutput: false,
	})

	if err != nil {
		// A backend that exists but cannot run a command is a defect, not an unsupported platform (on macOS the seatbelt profile once aborted every
		// process with exit 134 and this test silently skipped). Only a missing backend may skip.
		if _, berr := selectBackend(true); berr != nil {
			t.Skip("no production isolation backend on this host:", berr)
		}
		t.Fatalf("the production backend is available but cannot run `echo`: %v", err)
	}

	if rc.StdoutDigest == "" {
		t.Fatal("expected StdoutDigest to be populated in receipt")
	}

	if rc.Stdout != "" {
		t.Fatalf("expected raw Stdout to be omitted when CaptureOutput=false in production mode, got %q", rc.Stdout)
	}
}

func stringsSplit2(s, sep string) []string {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			return []string{s[:i], s[i+1:]}
		}
	}
	return []string{s}
}

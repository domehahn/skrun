package runtime

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/domehahn/skrun/internal/fsperm"
)

func randomSecret(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return "s3cr3t-" + hex.EncodeToString(b)
}

// Development backend: the secret is a 0400 file in the per-run private temp directory, named by <NAME>_FILE; never an env value.
func TestSecretReachesDevProcessAsFileOnly(t *testing.T) {
	secret := randomSecret(t)
	art := t.TempDir()
	pol := defaultTestPolicy(art)
	pol.AllowedSecrets = []string{"API_TOKEN"}
	pol.MaxOutputBytes = 4096
	rc, err := Execute(Request{Policy: pol, Workspace: t.TempDir(), ArtifactDir: art, Command: "sh",
		// GNU stat (Linux, Git for Windows) or BSD stat (macOS)
		Args:    []string{"-c", `cat "$API_TOKEN_FILE"; echo; env | grep -c '^API_TOKEN=' || true; stat -c %a "$API_TOKEN_FILE" 2>/dev/null || stat -f %Lp "$API_TOKEN_FILE"`},
		Secrets: map[string]string{"API_TOKEN": secret}})
	if err != nil {
		t.Fatalf("%v %+v", err, rc)
	}
	// Windows has no mode bits: 0400 becomes the read-only attribute, which Git for Windows' sh (mounted noacl) shows as 444. That the file is
	// owner-only there is the DACL's job, checked by TestSecretFilesAreOwnerOnly.
	wantMode := "400"
	if goruntime.GOOS == "windows" {
		wantMode = "444"
	}
	lines := strings.Split(strings.TrimSpace(rc.Stdout), "\n")
	if len(lines) != 3 || lines[0] != secret || lines[1] != "0" || lines[2] != wantMode {
		t.Fatalf("unexpected sandbox view: %q", rc.Stdout)
	}
}

// The secret files of the non-bubblewrap backends pass the same owner-only check as a production key file, on every platform.
func TestSecretFilesAreOwnerOnly(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "run")
	if err := os.Mkdir(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := fsperm.MakePrivateDir(tmp); err != nil {
		t.Fatal(err)
	}
	env, err := writeSecretFiles(Request{TempDir: tmp, Secrets: map[string]string{"API_TOKEN": randomSecret(t)}})
	if err != nil {
		t.Fatal(err)
	}
	var file string
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "API_TOKEN_FILE="); ok {
			file = v
		}
	}
	if file == "" {
		t.Fatalf("no API_TOKEN_FILE in %q", env)
	}
	for _, p := range []string{tmp, filepath.Dir(file), file} {
		if err := fsperm.CheckOwnerOnly(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// A secret the policy does not allow is refused before anything runs.
func TestSecretNotAllowedByPolicyIsRefused(t *testing.T) {
	art := t.TempDir()
	pol := defaultTestPolicy(art)
	rc, err := Execute(Request{Policy: pol, Workspace: t.TempDir(), ArtifactDir: art, Command: "echo", Args: []string{"x"}, Secrets: map[string]string{"OTHER": "v"}})
	if err == nil || rc.Started {
		t.Fatalf("an unallowed secret was delivered: %v %+v", err, rc)
	}
}

// The runtime never reads ambient SKRUN_SECRET_*: without Request.Secrets nothing is delivered even if the host variable is set.
func TestAmbientSecretIsNotDelivered(t *testing.T) {
	t.Setenv("SKRUN_SECRET_API_TOKEN", "ambient-value-123")
	art := t.TempDir()
	pol := defaultTestPolicy(art)
	pol.AllowedSecrets = []string{"API_TOKEN"}
	pol.MaxOutputBytes = 4096
	rc, err := Execute(Request{Policy: pol, Workspace: t.TempDir(), ArtifactDir: art, Command: "sh", Args: []string{"-c", `env; echo "[$API_TOKEN_FILE]"`}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rc.Stdout, "ambient-value-123") || !strings.Contains(rc.Stdout, "[]") {
		t.Fatalf("ambient secret reached the process: %s", rc.Stdout)
	}
}

func TestBubblewrapArgvCarriesNoSecretValue(t *testing.T) {
	if _, err := exec.LookPath("bwrap"); err != nil && !isLinux() {
		t.Skip("bubblewrap backend is Linux only")
	}
	if !isLinux() {
		t.Skip("bubblewrap backend is Linux only")
	}
	secret := randomSecret(t)
	secret2 := randomSecret(t)
	args, env, files := bwrapInvocation(t, map[string]string{"API_TOKEN": secret, "DB_PASSWORD": secret2})
	for _, a := range append(args, env...) {
		if strings.Contains(a, secret) || strings.Contains(a, secret2) {
			t.Fatalf("a secret value is in bwrap's argv/env: %q", a)
		}
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"--tmpfs /run/secrets", "--perms 0400 --file 3 /run/secrets/API_TOKEN", "--perms 0400 --file 4 /run/secrets/DB_PASSWORD",
		"--setenv API_TOKEN_FILE /run/secrets/API_TOKEN", "--setenv DB_PASSWORD_FILE /run/secrets/DB_PASSWORD"} {
		if !strings.Contains(joined, want) {
			t.Errorf("argv lacks %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "--setenv API_TOKEN ") || strings.Contains(joined, "--setenv DB_PASSWORD ") {
		t.Fatalf("a secret is still passed as --setenv NAME VALUE:\n%s", joined)
	}
	if files != 2 {
		t.Fatalf("want 2 inherited pipe fds, got %d", files)
	}
}

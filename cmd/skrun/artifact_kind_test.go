package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skrun/internal/artifact"
	"github.com/domehahn/skrun/internal/policy"
)

// kindFixture is newProdFixture with a manifest in the artifact directory (written before the digest is taken, via the mutate hook the fixture
// calls after digesting: so the directory is prepared by re-digesting here).
func kindFixture(t *testing.T, manifest string, hookAuthorization bool, mutate func(map[string]any)) prodFixture {
	t.Helper()
	echo, err := policy.ResolveCommand("echo")
	if err != nil {
		t.Skip("no echo binary")
	}
	sum, err := artifact.FileSHA256(echo)
	if err != nil {
		t.Fatal(err)
	}
	f := newProdFixtureWith(t, func(art string) {
		if manifest != "" {
			if err := os.WriteFile(filepath.Join(art, "skill.yaml"), []byte(manifest), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}, func(p map[string]any) {
		if hookAuthorization {
			now := time.Now().UTC()
			p["artifact_kind"] = policy.KindHook
			p["expires_at"] = now.Add(3 * time.Minute).Format(time.RFC3339)
			p["executables"] = []map[string]any{{"command": "echo", "path": echo, "sha256": sum}}
		}
		if mutate != nil {
			mutate(p)
		}
	})
	return f
}

const hookManifest = "name: notify\nversion: 1.0.0\nkind: hook\nhook:\n  events: [task.created]\n  command: [echo]\n  timeout_seconds: 5\n"

// Kind confusion in both directions is refused BEFORE the authorization is consumed; the matching kinds reach the consume.
func TestProductionArtifactKindConfusion(t *testing.T) {
	t.Setenv("SKRUN_SKGATE_TOKEN", "runner-token-for-the-stand-in")
	os.Unsetenv("SKRUN_SIGNING_KEY")
	cases := []struct {
		name     string
		manifest string
		hookAuth bool
		args     []string
		want     string // "" = must reach the consume
	}{
		{"skill authorization, skill package, default kind", "name: s\nversion: 1.0.0\n", false, []string{"--allow-unpinned-executables"}, ""},
		{"skill authorization, no manifest, explicit skill", "", false, []string{"--artifact-kind", "skill", "--allow-unpinned-executables"}, ""},
		{"hook authorization, hook package, hook run", hookManifest, true, []string{"--artifact-kind", "hook"}, ""},

		{"skill authorization used for a hook run", hookManifest, false, []string{"--artifact-kind", "hook", "--allow-unpinned-executables"}, "the authorization is for a skill, this run is a hook execution"},
		{"hook authorization used for a skill run", hookManifest, true, nil, "the authorization is for a hook, this run is a skill execution"},
		{"hook authorization used for a skill run, explicit", "name: s\nversion: 1.0.0\n", true, []string{"--artifact-kind", "skill"}, "the authorization is for a hook, this run is a skill execution"},
		{"skill authorization, hook package", hookManifest, false, []string{"--allow-unpinned-executables"}, "the package declares kind hook"},
		{"hook authorization, skill package", "name: s\nversion: 1.0.0\n", true, []string{"--artifact-kind", "hook"}, "the package declares kind skill"},
		{"hook authorization, package without manifest", "", true, []string{"--artifact-kind", "hook"}, "the package declares kind skill"},
		{"hook authorization, ambiguous manifest", "{kind: hook}\n", true, []string{"--artifact-kind", "hook"}, "block-style"},
		{"skill authorization, ambiguous manifest", "kind: skill\nkind: hook\n", false, []string{"--allow-unpinned-executables"}, "declared twice"},
		{"unknown kind requested", "", false, []string{"--artifact-kind", "plugin"}, "--artifact-kind \"plugin\" is unknown"},
		{"hook run with unpinned override", hookManifest, true, []string{"--artifact-kind", "hook", "--allow-unpinned-executables"}, "not accepted for a hook"},
	}
	for _, c := range cases {
		f := kindFixture(t, c.manifest, c.hookAuth, nil)
		err := f.exec(append([]string{"--sign-key-file", f.key}, c.args...)...)
		if c.want == "" {
			if err == nil || !strings.Contains(err.Error(), "not consumed") || f.consumes.Load() == 0 {
				t.Errorf("%s: want the run to reach the consume, got %v (consumes=%d)", c.name, err, f.consumes.Load())
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, want %q", c.name, err, c.want)
		}
		if n := f.consumes.Load(); n != 0 {
			t.Errorf("%s: the authorization was consumed %d times by a refused run", c.name, n)
		}
	}
}

// A hook authorization that is not what skgate issues for hooks (reusable, long-lived, unpinned) is refused although its signature is good.
func TestProductionHookAuthorizationShape(t *testing.T) {
	t.Setenv("SKRUN_SKGATE_TOKEN", "runner-token-for-the-stand-in")
	os.Unsetenv("SKRUN_SIGNING_KEY")
	for name, c := range map[string]struct {
		mutate func(map[string]any)
		want   string
	}{
		"two uses":     {func(p map[string]any) { p["max_uses"] = 2 }, "single-use"},
		"long lived":   {func(p map[string]any) { p["expires_at"] = time.Now().UTC().Add(20 * time.Minute).Format(time.RFC3339) }, "at most"},
		"no pin":       {func(p map[string]any) { delete(p, "executables") }, "not pinned by sha256"},
		"unknown kind": {func(p map[string]any) { p["artifact_kind"] = "plugin" }, "unknown artifact_kind"},
	} {
		f := kindFixture(t, hookManifest, true, c.mutate)
		err := f.exec("--sign-key-file", f.key, "--artifact-kind", "hook")
		if err == nil || !strings.Contains(err.Error(), c.want) || f.consumes.Load() != 0 {
			t.Errorf("%s: err=%v consumes=%d, want %q", name, err, f.consumes.Load(), c.want)
		}
	}
}

// An Evaluation Authorization is never an execution authorization, for a hook run exactly as for a skill run; and --artifact-kind cannot be
// combined with --evaluation.
func TestEvaluationAuthorizationNeverRunsAHook(t *testing.T) {
	t.Setenv("SKRUN_SKGATE_TOKEN", "runner-token-for-the-stand-in")
	os.Unsetenv("SKRUN_SIGNING_KEY")
	f := kindFixture(t, hookManifest, true, nil)
	// the same bytes, relabelled as an Evaluation Authorization envelope
	data, _ := os.ReadFile(f.authz)
	relabelled := strings.Replace(string(data), policy.AuthorizationPayloadType, "application/vnd.skeval.evaluation-authorization.v1+json", 1)
	if relabelled == string(data) {
		t.Fatal("fixture: payload type not found")
	}
	if err := os.WriteFile(f.authz, []byte(relabelled), 0o600); err != nil {
		t.Fatal(err)
	}
	err := f.exec("--sign-key-file", f.key, "--artifact-kind", "hook")
	if err == nil || !strings.Contains(err.Error(), "Evaluation Authorization") {
		t.Fatalf("an Evaluation Authorization was not refused for a hook run: %v", err)
	}
	if f.consumes.Load() != 0 {
		t.Fatal("consumed")
	}
	err = execCmd([]string{"--evaluation", "--artifact-kind", "hook", "--artifact-dir", f.art, "--", "echo", "hi"})
	if err == nil || !strings.Contains(err.Error(), "not accepted with --evaluation") {
		t.Fatalf("--artifact-kind with --evaluation: %v", err)
	}
}

// Development mode (--policy) has no authorization; the package kind must still match what the run was asked for.
func TestDevelopmentArtifactKind(t *testing.T) {
	os.Unsetenv("SKRUN_SIGNING_KEY")
	run := func(manifest string, extra ...string) error {
		dir := t.TempDir()
		art, ws := filepath.Join(dir, "art"), filepath.Join(dir, "ws")
		_ = os.MkdirAll(art, 0o755)
		_ = os.MkdirAll(ws, 0o755)
		_ = os.WriteFile(filepath.Join(art, "SKILL.md"), []byte("# s\n"), 0o644)
		if manifest != "" {
			_ = os.WriteFile(filepath.Join(art, "skill.yaml"), []byte(manifest), 0o644)
		}
		d, err := artifact.DigestDirectory(art)
		if err != nil {
			t.Fatal(err)
		}
		pol := filepath.Join(dir, "policy.json")
		_ = os.WriteFile(pol, []byte(`{"schema_version":"1.0.0","artifact_digest":"`+d+`","allowed_commands":["definitely-not-a-command"],"allowed_secrets":[],"allow_workspace_write":false,"allow_network":false,"timeout_seconds":5,"max_output_bytes":1024}`), 0o600)
		args := append([]string{"--policy", pol, "--artifact-dir", art, "--workspace", ws, "--receipt", filepath.Join(dir, "r.json")}, extra...)
		return execCmd(append(args, "--", "echo", "hi"))
	}
	kindErr := func(err error) bool { return err != nil && strings.Contains(err.Error(), "artifact kind mismatch") }
	if err := run(hookManifest); !kindErr(err) {
		t.Fatalf("a hook package ran as a skill in development mode: %v", err)
	}
	if err := run("name: s\n", "--artifact-kind", "hook"); !kindErr(err) {
		t.Fatalf("a skill package ran as a hook in development mode: %v", err)
	}
	if err := run("", "--artifact-kind", "hook"); !kindErr(err) {
		t.Fatalf("a package without manifest ran as a hook in development mode: %v", err)
	}
	// matching kinds get past the kind check (and are then refused by the policy, which allows no such command)
	if err := run(hookManifest, "--artifact-kind", "hook"); err == nil || kindErr(err) {
		t.Fatalf("hook package as hook: %v", err)
	}
	if err := run("name: s\n"); err == nil || kindErr(err) {
		t.Fatalf("skill package as skill: %v", err)
	}
}

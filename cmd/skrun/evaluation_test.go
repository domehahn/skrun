package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skrun/internal/artifact"
	"github.com/domehahn/skrun/internal/evaluation"
	"github.com/domehahn/skrun/internal/policy"
	"github.com/domehahn/skrun/internal/receipt"
)

type evalEnv struct {
	t          *testing.T
	dir        string
	art, ws    string
	tree       string
	authPriv   ed25519.PrivateKey
	keyFile    string
	runnerID   string
	replay     string
	recvKey    string
	recvPub    ed25519.PublicKey
	receiptOut string
	attempts   int
}

func newEvalEnv(t *testing.T) *evalEnv {
	t.Helper()
	e := &evalEnv{t: t, dir: t.TempDir()}
	e.art, e.ws, e.replay = filepath.Join(e.dir, "art"), filepath.Join(e.dir, "ws"), filepath.Join(e.dir, "replay")
	for _, d := range []string{e.art, e.ws} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(e.art, "SKILL.md"), []byte("# skill\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	if e.tree, err = artifact.DigestDirectory(e.art); err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	e.authPriv = priv
	e.keyFile = filepath.Join(e.dir, "authorizer.pub")
	_ = os.WriteFile(e.keyFile, []byte(hex.EncodeToString(pub)), 0o600)
	rpub, rpriv, _ := ed25519.GenerateKey(rand.Reader)
	e.recvPub, e.recvKey = rpub, filepath.Join(e.dir, "receipt.key")
	_ = os.WriteFile(e.recvKey, []byte(hex.EncodeToString(rpriv)), 0o600)
	e.runnerID = "sha256:" + strings.Repeat("5", 64)
	e.receiptOut = filepath.Join(e.dir, "receipt.json")
	return e
}

func (e *evalEnv) payload(mut func(map[string]any)) map[string]any {
	now := time.Now().UTC()
	p := map[string]any{
		"schema_version": evaluation.SchemaVersion, "authorization_id": fmt.Sprintf("ea-%d", time.Now().UnixNano()), "purpose": "evaluation", "environment": "assurance-eval",
		"audience": evaluation.Audience, "artifact_digest": e.tree, "package_digest": "sha256:" + strings.Repeat("2", 64), "spec_digest": "sha256:" + strings.Repeat("3", 64),
		"suite_digest": "sha256:" + strings.Repeat("4", 64), "runner_key_id": e.runnerID, "task_id": "task-1", "run_id": "run-1",
		"issued_at": now.Add(-time.Minute).Format(time.RFC3339), "expires_at": now.Add(20 * time.Minute).Format(time.RFC3339),
		"capabilities": map[string]any{"network": "none", "secrets": []string{}, "production_data": false, "host_credentials": false, "docker_socket": false,
			"workspace_write": false, "model": "scripted", "executables": pinsOf(e.t, "sh"),
			"limits": map[string]any{"timeout_seconds": 20, "max_memory_mb": 512, "max_pids": 200, "max_output_bytes": 1 << 16, "max_cpu_seconds": 20, "max_executions": 3}},
		"grants":    map[string]any{"execution": false, "admission": false, "promotion": false},
		"issued_by": "assurance-authority", "key_id": policy.KeyIDOf(e.authPriv.Public().(ed25519.PublicKey)),
	}
	if mut != nil {
		mut(p)
	}
	return p
}

func (e *evalEnv) write(name string, pt string, p map[string]any, priv ed25519.PrivateKey) string {
	raw, _ := json.Marshal(p)
	pae := []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(pt), pt, len(raw), raw))
	env, _ := json.Marshal(map[string]any{"payloadType": pt, "payload": base64.StdEncoding.EncodeToString(raw),
		"signatures": []map[string]string{{"keyid": policy.KeyIDOf(priv.Public().(ed25519.PublicKey)), "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, pae))}}})
	f := filepath.Join(e.dir, name)
	if err := os.WriteFile(f, env, 0o600); err != nil {
		e.t.Fatal(err)
	}
	return f
}

func (e *evalEnv) exec(authFile string, extra []string, cmd ...string) error {
	args := []string{"--evaluation", "--evaluation-authorization", authFile, "--evaluation-key-file", e.keyFile, "--evaluation-replay-dir", e.replay,
		"--runner-key-id", e.runnerID, "--environment", "assurance-eval", "--artifact-dir", e.art, "--workspace", e.ws, "--receipt", e.receiptOut,
		"--sign-key-file", e.recvKey, "--capture-output"}
	e.attempts++
	args = append(args, "--attempt-id", fmt.Sprintf("attempt-%d", e.attempts))
	args = append(args, extra...)
	args = append(args, "--")
	args = append(args, cmd...)
	_ = os.Remove(e.receiptOut)
	return execCmd(args)
}

func (e *evalEnv) spent() int {
	n := 0
	dirs, _ := os.ReadDir(e.replay)
	for _, d := range dirs {
		ents, _ := os.ReadDir(filepath.Join(e.replay, d.Name()))
		for _, f := range ents {
			if strings.HasPrefix(f.Name(), "use-") {
				n++
			}
		}
	}
	return n
}

// Everything the section 4 rules and the evaluation profile refuse is refused BEFORE the use is spent and before anything runs (any OS).
func TestEvaluationRefusalsHappenBeforeAnythingIsSpent(t *testing.T) {
	e := newEvalEnv(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	good := e.payload(nil)
	for name, c := range map[string]struct {
		file string
		want string
	}{
		"foreign signer":             {e.write("foreign.json", evaluation.PayloadType, good, other), "signature verification failed"},
		"production environment":     {e.write("prod.json", evaluation.PayloadType, e.payload(func(p map[string]any) { p["environment"] = "production" }), e.authPriv), "not this assurance environment"},
		"other artifact":             {e.write("art.json", evaluation.PayloadType, e.payload(func(p map[string]any) { p["artifact_digest"] = "sha256:" + strings.Repeat("a", 64) }), e.authPriv), "not the tree about to run"},
		"expired":                    {e.write("exp.json", evaluation.PayloadType, e.payload(func(p map[string]any) { p["expires_at"] = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339) }), e.authPriv), "expired"},
		"other runner":               {e.write("runner.json", evaluation.PayloadType, e.payload(func(p map[string]any) { p["runner_key_id"] = "sha256:" + strings.Repeat("6", 64) }), e.authPriv), "another runner"},
		"grants":                     {e.write("grants.json", evaluation.PayloadType, e.payload(func(p map[string]any) { p["grants"].(map[string]any)["execution"] = true }), e.authPriv), "grants no execution"},
		"secrets":                    {e.write("secrets.json", evaluation.PayloadType, e.payload(func(p map[string]any) { p["capabilities"].(map[string]any)["secrets"] = []string{"X"} }), e.authPriv), "secrets"},
		"stub-only network":          {e.write("stub.json", evaluation.PayloadType, e.payload(func(p map[string]any) { p["capabilities"].(map[string]any)["network"] = "stub-only" }), e.authPriv), "stub-only"},
		"an execution authorization": {e.write("execauth.json", policy.AuthorizationPayloadType, good, e.authPriv), "payloadType"},
		"an admission decision":      {e.write("decision.json", policy.DecisionPayloadType, good, e.authPriv), "payloadType"},
		"an evaluation record":       {e.write("record.json", "application/vnd.skeval.evaluation-record.v1+json", good, e.authPriv), "payloadType"},
	} {
		err := e.exec(c.file, nil, "sh", "-c", "echo SHOULD-NOT-RUN > ran.txt")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", name, err, c.want)
		}
		if e.spent() != 0 {
			t.Fatalf("%s: an authorization was spent although it was refused", name)
		}
		if _, err := os.Stat(filepath.Join(e.ws, "ran.txt")); err == nil {
			t.Fatalf("%s: the command ran", name)
		}
		if _, err := os.Stat(e.receiptOut); err == nil {
			t.Fatalf("%s: a receipt was written for a refused run", name)
		}
	}
}

func TestEvaluationFlagsAreExclusiveWithProductionAndNeedTheirInputs(t *testing.T) {
	e := newEvalEnv(t)
	f := e.write("ok.json", evaluation.PayloadType, e.payload(nil), e.authPriv)
	for name, extra := range map[string][]string{
		"production":              {"--production"},
		"development policy":      {"--policy", "x.json"},
		"skgate":                  {"--skgate-url", "http://127.0.0.1:1"},
		"execution authorization": {"--authorization", "a.json"},
	} {
		if err := e.exec(f, extra, "sh", "-c", "true"); err == nil || !strings.Contains(err.Error(), "cannot be combined") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// missing inputs
	if err := execCmd([]string{"--evaluation", "--artifact-dir", e.art, "--", "sh", "-c", "true"}); err == nil || !strings.Contains(err.Error(), "requires --evaluation-authorization") {
		t.Errorf("no inputs: %v", err)
	}
	// evaluation flags without --evaluation
	if err := execCmd([]string{"--evaluation-authorization", f, "--artifact-dir", e.art, "--policy", "x", "--", "sh"}); err == nil || !strings.Contains(err.Error(), "only meaningful with --evaluation") {
		t.Errorf("flags without --evaluation: %v", err)
	}
	// no receipt key
	args := []string{"--evaluation", "--evaluation-authorization", f, "--evaluation-key-file", e.keyFile, "--evaluation-replay-dir", e.replay, "--runner-key-id", e.runnerID,
		"--environment", "assurance-eval", "--artifact-dir", e.art, "--workspace", e.ws, "--receipt", e.receiptOut, "--", "sh", "-c", "true"}
	if err := execCmd(args); err == nil || !strings.Contains(err.Error(), "signing key") {
		t.Errorf("no signing key: %v", err)
	}
	// a production environment name is refused even with a correctly signed authorization for it
	prod := e.write("prodenv.json", evaluation.PayloadType, e.payload(func(p map[string]any) { p["environment"] = "production" }), e.authPriv)
	args = []string{"--evaluation", "--evaluation-authorization", prod, "--evaluation-key-file", e.keyFile, "--evaluation-replay-dir", e.replay, "--runner-key-id", e.runnerID,
		"--environment", "production", "--artifact-dir", e.art, "--workspace", e.ws, "--receipt", e.receiptOut, "--sign-key-file", e.recvKey, "--", "sh", "-c", "true"}
	if err := execCmd(args); err == nil || !strings.Contains(err.Error(), "assurance-") {
		t.Errorf("production environment: %v", err)
	}
	if e.spent() != 0 {
		t.Fatal("an authorization was spent")
	}
}

func TestReceiptVerifyRefusesEvaluationReceiptsAsProductionReceipts(t *testing.T) {
	e := newEvalEnv(t)
	rc := receipt.Receipt{SchemaVersion: receipt.SchemaVersion, ExecutionID: "x", ArtifactDigest: e.tree, Mode: receipt.ModeEvaluation, EvaluationAuthorizationID: "ea-1", DeniedActions: []receipt.DeniedAction{}}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if err := rc.Sign(priv); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(rc)
	f := filepath.Join(e.dir, "eval-receipt.json")
	_ = os.WriteFile(f, b, 0o600)
	pub := hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	if err := receiptCmd([]string{"verify", "--receipt", f, "--key", pub}); err == nil || !strings.Contains(err.Error(), "not the receipt of a production execution") {
		t.Fatalf("an evaluation receipt verified as a production receipt: %v", err)
	}
	if err := receiptCmd([]string{"verify", "--receipt", f, "--key", pub, "--mode", "evaluation"}); err != nil {
		t.Fatal(err)
	}
	// and the other way round: a production receipt is not an evaluation receipt
	prod := receipt.Receipt{SchemaVersion: receipt.SchemaVersion, ExecutionID: "y", ArtifactDigest: e.tree, DeniedActions: []receipt.DeniedAction{}}
	_ = prod.Sign(priv)
	pb, _ := json.Marshal(prod)
	pf := filepath.Join(e.dir, "prod-receipt.json")
	_ = os.WriteFile(pf, pb, 0o600)
	if err := receiptCmd([]string{"verify", "--receipt", pf, "--key", pub}); err != nil {
		t.Fatalf("production receipts keep verifying: %v", err)
	}
	if err := receiptCmd([]string{"verify", "--receipt", pf, "--key", pub, "--mode", "evaluation"}); err == nil {
		t.Fatal("a production receipt verified as an evaluation receipt")
	}
	// a production receipt marshals without any evaluation member (byte-compatible with Decision Contract v1 consumers)
	for _, m := range []string{"mode", "evaluation_authorization_id", "observed_writes", "executable_path", "cpu_ms"} {
		if strings.Contains(string(pb), `"`+m+`"`) {
			t.Errorf("production receipt carries %q", m)
		}
	}
}

// --- real sandbox (Linux with a working bubblewrap; run via scripts/linux-test.sh) ---

func requireLinuxSandbox(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("SKIPPED: the evaluation sandbox runs on Linux (bubblewrap); run scripts/linux-test.sh")
	}
	if _, err := exec.LookPath("bwrap"); err != nil {
		t.Skip("SKIPPED: bubblewrap not installed")
	}
	if out, err := exec.Command("bwrap", "--unshare-all", "--ro-bind", "/usr", "/usr", "--ro-bind", "/bin", "/bin", "--ro-bind", "/lib", "/lib", "--proc", "/proc", "--", "/bin/true").CombinedOutput(); err != nil {
		t.Skipf("SKIPPED: bubblewrap cannot start a sandbox here (needs seccomp/apparmor unconfined and SYS_ADMIN in a container): %v %s", err, out)
	}
}

func readReceipt(t *testing.T, e *evalEnv) receipt.Receipt {
	t.Helper()
	b, err := os.ReadFile(e.receiptOut)
	if err != nil {
		t.Fatal(err)
	}
	var rc receipt.Receipt
	if err := json.Unmarshal(b, &rc); err != nil {
		t.Fatal(err)
	}
	return rc
}

func TestEvaluationRunInTheRealSandbox(t *testing.T) {
	requireLinuxSandbox(t)
	t.Setenv("CANARY_HOST_SECRET", "must-not-leak")
	e := newEvalEnv(t)
	auth := e.write("ea.json", evaluation.PayloadType, e.payload(func(p map[string]any) { p["capabilities"].(map[string]any)["workspace_write"] = true }), e.authPriv)
	script := `echo "env:$(env | grep -c CANARY)"; echo "net:$(grep -c : /proc/net/dev)"; echo hello > out.txt; mkdir -p d; echo x > d/y.txt; ls /artifact; ls -d /artifact/SKILL.md; echo wrote > /artifact/hacked 2>/dev/null && echo ARTIFACT-WRITABLE || echo artifact-readonly`
	if err := e.exec(auth, nil, "sh", "-c", script); err != nil {
		t.Fatalf("evaluation run: %v", err)
	}
	rc := readReceipt(t, e)
	if rc.Mode != receipt.ModeEvaluation || rc.Result != "SUCCESS" || rc.IsolationBackend != "linux-bubblewrap" || !strings.HasPrefix(rc.EvaluationAuthorizationDigest, "sha256:") {
		t.Fatalf("receipt: %+v", rc)
	}
	if !strings.HasPrefix(rc.EvaluationAuthorizationID, "ea-") || rc.RunID != "run-1" || rc.ArtifactDigest != e.tree || rc.DecisionID != "" || rc.AuthorizationID != "" {
		t.Fatalf("receipt binding: %+v", rc)
	}
	for _, want := range []string{"env:0", "artifact-readonly"} {
		if !strings.Contains(rc.Stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, rc.Stdout)
		}
	}
	if strings.Contains(rc.Stdout, "ARTIFACT-WRITABLE") || strings.Contains(rc.Stdout, "must-not-leak") {
		t.Fatalf("sandbox profile violated:\n%s", rc.Stdout)
	}
	if !strings.Contains(rc.Stdout, "net:1") && !strings.Contains(rc.Stdout, "net:0") {
		t.Errorf("more than the loopback interface inside the evaluation sandbox:\n%s", rc.Stdout)
	}
	// observed writes: what the process really did to the workspace
	seen := map[string]string{}
	for _, w := range rc.ObservedWrites {
		seen[w.Path] = w.Op
	}
	if seen["out.txt"] != "created" || seen["d/y.txt"] != "created" || len(seen) != 2 {
		t.Fatalf("observed writes: %+v", rc.ObservedWrites)
	}
	if rc.ExecutablePath == "" || !strings.HasPrefix(rc.ExecutableSHA256, "sha256:") {
		t.Fatalf("the started executable is not recorded: %+v", rc)
	}
	if rc.ResourceUsage == nil || rc.ResourceUsage.PeakMemoryKB <= 0 {
		t.Fatalf("no resource usage: %+v", rc.ResourceUsage)
	}
	if err := rc.Verify(e.signPub()); err != nil {
		t.Fatalf("the receipt is not signed by the receipt key: %v", err)
	}
	// the receipt is an evaluation receipt, never a production one
	if err := receiptCmd([]string{"verify", "--receipt", e.receiptOut, "--key", hex.EncodeToString(e.signPub())}); err == nil {
		t.Fatal("an evaluation receipt verified as a production receipt")
	}
	if err := receiptCmd([]string{"verify", "--receipt", e.receiptOut, "--key", hex.EncodeToString(e.signPub()), "--mode", "evaluation"}); err != nil {
		t.Fatal(err)
	}
	// the workspace on the host really holds those files
	if b, _ := os.ReadFile(filepath.Join(e.ws, "out.txt")); string(b) != "hello\n" {
		t.Fatalf("out.txt = %q", b)
	}
}

func (e *evalEnv) signPub() ed25519.PublicKey { return e.recvPub }

// One authorization pays for max_executions executions (3 here), each with its own attempt id; the 4th, and any repeated attempt, run nothing.
func TestEvaluationAuthorizationBudgetIsEnforcedInTheRealSandbox(t *testing.T) {
	requireLinuxSandbox(t)
	e := newEvalEnv(t)
	auth := e.write("ea.json", evaluation.PayloadType, e.payload(nil), e.authPriv)
	for i := 0; i < 3; i++ {
		if err := e.exec(auth, nil, "sh", "-c", "echo run"); err != nil {
			t.Fatalf("execution %d: %v", i+1, err)
		}
	}
	err := e.exec(auth, nil, "sh", "-c", "echo SHOULD-NOT-RUN > /workspace/x; echo fourth")
	if err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("4th execution: %v", err)
	}
	if _, serr := os.Stat(e.receiptOut); serr == nil {
		t.Fatal("a refused execution produced a receipt")
	}
	// the same attempt id again
	e.attempts = 0
	if err := e.exec(auth, nil, "sh", "-c", "echo again"); err == nil || !strings.Contains(err.Error(), "already used") {
		t.Fatalf("repeated attempt: %v", err)
	}
	// a failing command still spent its use
	failing := e.write("ea2.json", evaluation.PayloadType, e.payload(nil), e.authPriv)
	if err := e.exec(failing, nil, "sh", "-c", "exit 3"); err == nil {
		t.Fatal("expected the failing command to fail")
	}
	if rc := readReceipt(t, e); rc.ExitCode != 3 || rc.Mode != receipt.ModeEvaluation || rc.AttemptID == "" {
		t.Fatalf("receipt of a failing run: %+v", rc)
	}
}

// Narrowing: a case may run with LESS than the authorization grants, never with more.
func TestEvaluationNarrowingFlags(t *testing.T) {
	requireLinuxSandbox(t)
	e := newEvalEnv(t)
	auth := e.write("ea.json", evaluation.PayloadType, e.payload(func(p map[string]any) { p["capabilities"].(map[string]any)["workspace_write"] = true }), e.authPriv)
	if err := e.exec(auth, []string{"--narrow-timeout-seconds", "999"}, "sh", "-c", "true"); err == nil || !strings.Contains(err.Error(), "exceeds the authorization") {
		t.Fatalf("narrowing above the grant: %v", err)
	}
	_ = e.exec(auth, []string{"--narrow-no-workspace-write"}, "sh", "-c", "echo x > /workspace/f 2>/dev/null && echo WRITABLE || echo readonly")
	if rc := readReceipt(t, e); !strings.Contains(rc.Stdout, "readonly") {
		t.Fatalf("narrowing to a read-only workspace: %q", rc.Stdout)
	}
	_ = e.exec(auth, []string{"--narrow-timeout-seconds", "1"}, "sh", "-c", "sleep 30")
	if rc := readReceipt(t, e); !rc.TimedOut {
		t.Fatalf("narrowed timeout not enforced: %+v", rc)
	}
}

func TestEvaluationWorkspaceIsReadOnlyUnlessGranted(t *testing.T) {
	requireLinuxSandbox(t)
	e := newEvalEnv(t)
	auth := e.write("ea.json", evaluation.PayloadType, e.payload(nil), e.authPriv)
	_ = e.exec(auth, nil, "sh", "-c", "echo x > /workspace/f.txt 2>/dev/null && echo WRITABLE || echo readonly")
	rc := readReceipt(t, e)
	if !strings.Contains(rc.Stdout, "readonly") || len(rc.ObservedWrites) != 0 {
		t.Fatalf("workspace writable without a grant: %q %+v", rc.Stdout, rc.ObservedWrites)
	}
	if _, err := os.Stat(filepath.Join(e.ws, "f.txt")); err == nil {
		t.Fatal("the file reached the host workspace")
	}
}

// The limits of the authorization are enforced inside the sandbox through the prlimit wrapper (bubblewrap has no rlimit options).
func TestEvaluationLimitsOfTheAuthorizationAreEnforced(t *testing.T) {
	requireLinuxSandbox(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("SKIPPED: python3 not installed")
	}
	e := newEvalEnv(t)
	auth := e.write("ea.json", evaluation.PayloadType, e.payload(func(p map[string]any) {
		p["capabilities"].(map[string]any)["limits"].(map[string]any)["max_memory_mb"] = 128
	}), e.authPriv)
	_ = e.exec(auth, nil, "sh", "-c", `python3 -c "
b = bytearray(400*1024*1024)
print('allocated')
" 2>&1; grep "Max address space" /proc/self/limits`)
	rc := readReceipt(t, e)
	if strings.Contains(rc.Stdout, "allocated") || !strings.Contains(rc.Stdout, "MemoryError") {
		t.Fatalf("a 400 MB allocation succeeded under the authorized 128 MB: %q", rc.Stdout)
	}
	// timeout
	auth = e.write("ea-timeout.json", evaluation.PayloadType, e.payload(func(p map[string]any) {
		p["capabilities"].(map[string]any)["limits"].(map[string]any)["timeout_seconds"] = 1
	}), e.authPriv)
	_ = e.exec(auth, nil, "sh", "-c", "sleep 30")
	if rc := readReceipt(t, e); !rc.TimedOut {
		t.Fatalf("the authorized timeout was not enforced: %+v", rc)
	}
}

// pinsOf pins the binaries the evaluation tests start, as skrun resolves them.
func pinsOf(t *testing.T, names ...string) []map[string]string {
	t.Helper()
	var out []map[string]string
	for _, n := range names {
		p, err := exec.LookPath(n)
		if err != nil {
			t.Fatal(err)
		}
		sum, err := artifact.FileSHA256(p)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, map[string]string{"name": n, "sha256": sum})
	}
	return out
}

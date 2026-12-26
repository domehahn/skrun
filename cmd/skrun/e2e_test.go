package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domehahn/skrun/internal/artifact"
)

// End-to-end: a REAL `skgate serve --production` and the REAL `skrun exec --production` binary, with a signed skil security evidence for a real
// artifact directory, a real admission decision, a real execution authorization, real consumption and, where the host has one, the real OS sandbox.
//
// The skgate checkout is $SKGATE_SRC (a checkout of the branch that implements the execution authorization API), else ../skgate next to this
// repository. It is skipped, with an explicit message, only when that checkout does not exist.
//
// Evidence: this test writes a fixture evidence (byte for byte as skil's library does). The REAL chain, `skil evidence emit` evidence through real
// skgate to a real `skrun exec --production --package`, is TestEndToEndRealSkilEvidence (e2e_skil_test.go, needs $SKIL_SRC). The older
// SKRUN_E2E_EVIDENCE_CMD hook (<cmd> <artifact-dir> <out-dir>) still works here, but its evidence is about a directory digest, not about a skil
// package, so it cannot carry skil's tree-digest mapping; use the real-evidence test instead.
//
// skgate main enforces its production invariants (docs/PRODUCTION_INVARIANTS.md): the policy sets require_evaluation, require_complete and
// require_tree_digest, the request carries a Verified Evaluation signed by an evaluation-verifier key (test vector), the decision and
// evaluation-authorizer keys are in a loopback Transit stub and the gate has a --gate-id (skgate_production_helper_test.go).

func skgateSrc(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("SKGATE_SRC")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "skgate")
	}
	if st, err := os.Stat(filepath.Join(dir, "cmd", "skgate", "main.go")); err != nil || st.IsDir() {
		t.Skipf("SKIPPED: no skgate checkout at %q (set SKGATE_SRC); the end-to-end test did not run", dir)
	}
	return dir
}

func build(t *testing.T, dir, out, pkg string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = dir
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s in %s: %v\n%s", pkg, dir, err, b)
	}
}

// pinOf is the policy pin for a command on this host: the resolved path and the sha256 of the binary.
func pinOf(t *testing.T, command string) map[string]string {
	t.Helper()
	p, err := exec.LookPath(command)
	if err != nil {
		t.Skipf("no %s on PATH", command)
	}
	if p, err = filepath.EvalSymlinks(p); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return map[string]string{"path": p, "sha256": "sha256:" + hex.EncodeToString(sum[:])}
}

func freeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// makeEvidence returns the signed security evidence envelope for digest and the PEM of the key that signed it.
func makeEvidence(t *testing.T, tmp, artDir, digest string) (map[string]any, string) {
	t.Helper()
	return makeEvidenceOf(t, tmp, artDir, digest, "compiled-skill", "evidence-key")
}

// makeEvidenceOf is makeEvidence for a given signed subject.artifact_type ("hook-package" for a hook) and evidence key id.
func makeEvidenceOf(t *testing.T, tmp, artDir, digest, artifactType, keyID string) (map[string]any, string) {
	t.Helper()
	if c := os.Getenv("SKRUN_E2E_EVIDENCE_CMD"); c != "" {
		out := filepath.Join(tmp, "evidence")
		_ = os.MkdirAll(out, 0o755)
		if b, err := exec.Command(c, artDir, out).CombinedOutput(); err != nil {
			t.Fatalf("SKRUN_E2E_EVIDENCE_CMD: %v\n%s", err, b)
		}
		var env map[string]any
		raw, err := os.ReadFile(filepath.Join(out, "evidence.dsse.json"))
		if err != nil || json.Unmarshal(raw, &env) != nil {
			t.Fatalf("evidence.dsse.json: %v", err)
		}
		pemB, err := os.ReadFile(filepath.Join(out, "evidence-key.pem"))
		if err != nil {
			t.Fatal(err)
		}
		t.Log("evidence: produced by SKRUN_E2E_EVIDENCE_CMD (real skil)")
		return env, string(pemB)
	}
	t.Log("evidence: FIXTURE written by this test, not by skil (skil issue #130: no CLI emits SecurityEvidenceV1 yet)")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	issued := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	ev := map[string]any{
		"schema_version": "1.0", "provider": "skil", "provider_version": "0.6.0",
		// tree_digest: production requires the signed evidence to name the unpacked tree skrun binds (here the directory IS the artifact)
		"subject":      map[string]any{"digest": digest, "tree_digest": digest, "artifact_type": artifactType, "name": "e2e"},
		"scan":         map[string]any{"status": "PASS", "verdict": "CLEAR", "critical_count": 0, "high_count": 0, "medium_count": 0, "low_count": 0},
		"verification": map[string]any{"declared_vs_observed_match": true, "mismatches": []string{}},
		"assurance":    map[string]any{"closure_state": "SAFE", "completeness_classification": "FULL", "completion_ratio": 1},
		"capabilities": []string{"filesystem_read"}, "risk": map[string]any{"trust_score": 90, "trust_level": "HIGH"},
		"complete": true, "issued_at": issued.Format(time.RFC3339), "expires_at": issued.Add(24 * time.Hour).Format(time.RFC3339),
		"evidence_digest": "sha256:" + strings.Repeat("e", 64),
		"sbom":            skillBOM(t, digest, digest, artDir),
	}
	ev["checks"], ev["pipeline"] = evidencePipeline("sha256:" + strings.Repeat("1", 64)) // the record digest of productionEvaluation
	raw, _ := json.Marshal(ev)
	const typ = "application/vnd.skil.security-evidence.v1+json"
	paeB := append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(typ), typ, len(raw))), raw...)
	sig := ed25519.Sign(priv, paeB)
	env := map[string]any{"payloadType": typ, "payload": base64.StdEncoding.EncodeToString(raw),
		"signatures": []map[string]string{{"keyid": keyID, "sig": base64.StdEncoding.EncodeToString(sig)}}}
	return env, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// syncBuf is a bytes.Buffer that the test can read while the child process is still writing to it.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type skgateProc struct {
	t      *testing.T
	bin    string
	args   []string
	env    []string
	cmd    *exec.Cmd
	logs   *syncBuf
	base   string
	waited chan struct{}
}

func (p *skgateProc) start() {
	p.t.Helper()
	p.logs = &syncBuf{}
	p.cmd = exec.Command(p.bin, p.args...)
	p.cmd.Env = append(os.Environ(), p.env...)
	p.cmd.Stdout, p.cmd.Stderr = p.logs, p.logs
	if err := p.cmd.Start(); err != nil {
		p.t.Fatal(err)
	}
	p.waited = make(chan struct{})
	go func() { _ = p.cmd.Wait(); close(p.waited) }()
	deadline := time.Now().Add(20 * time.Second)
	for {
		if resp, err := http.Get(p.base + "/readyz"); err == nil {
			ok := resp.StatusCode == 200
			resp.Body.Close()
			if ok {
				return
			}
		}
		if time.Now().After(deadline) {
			p.t.Fatalf("skgate did not become ready:\n%s", p.logs.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (p *skgateProc) stop() {
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
		<-p.waited
	}
}

func TestEndToEndProductionExecution(t *testing.T) {
	src := skgateSrc(t)
	tmp := t.TempDir()
	skgateBin, skrunBin := filepath.Join(tmp, "skgate"), filepath.Join(tmp, "skrun")
	build(t, src, skgateBin, "./cmd/skgate")
	build(t, "../..", skrunBin, "./cmd/skrun")

	art := filepath.Join(tmp, "artifact")
	ws := filepath.Join(tmp, "workspace")
	for _, d := range []string{art, ws} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(art, "SKILL.md"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	digest, err := artifact.DigestDirectory(art)
	if err != nil {
		t.Fatal(err)
	}
	evEnv, evPEM := makeEvidence(t, tmp, art, digest)

	pol := map[string]any{
		"schema_version": "1.0.0", "name": "e2e", "environments": []string{"production"},
		// every production invariant (require_evaluation, require_complete, require_tree_digest) and the evaluation block that authorizes the
		// production Verified Evaluation (adp-harness, attested provider model, pinned driver and runner key)
		"assurance":    productionAssurance("0.6.0"),
		"evaluation":   productionEvaluationPolicy(),
		"signatures":   productionSignatures(),
		"capabilities": map[string]any{"deny": []string{"arbitrary_shell", "unrestricted_network", "unrestricted_secret_access"}, "approval_required": []string{"external_api", "filesystem_write"}},
		"provenance":   productionProvenance(),
		"risk":         map[string]any{"maximum": "medium"},
		"runtime": map[string]any{"allowed_commands": []string{"echo", "sleep"}, "allowed_secrets": []string{}, "allow_workspace_write": false, "allow_network": false, "timeout_seconds": 20, "max_output_bytes": 4096,
			// NEW-2: the authorization pins the binaries (resolved path + sha256); skrun refuses anything PATH resolves to that differs
			"executables": map[string]any{"echo": pinOf(t, "echo"), "sleep": pinOf(t, "sleep")}},
	}
	polFile := filepath.Join(tmp, "policy.json")
	pb, _ := json.Marshal(pol)
	_ = os.WriteFile(polFile, pb, 0o600)

	vk, bk := newVerifierKey(t), newBuilderKey(t)
	trust := writeTrustBundle(t, tmp, []map[string]any{{"id": "evidence-key", "purpose": "evidence-provider", "algorithm": "ed25519", "public_key_pem": evPEM}, vk.trusted(), bk.trusted()}, nil)
	// the policy validator is the migration gate: it accepts this policy
	if b, err := exec.Command(skgateBin, "policy", "validate", "--policy", polFile).CombinedOutput(); err != nil {
		t.Fatalf("skgate policy validate: %v\n%s", err, b)
	}

	keyFile, pubFile := filepath.Join(tmp, "decision.key"), filepath.Join(tmp, "decision.pub")
	if b, err := exec.Command(skgateBin, "keygen", "--out", keyFile, "--pub-out", pubFile).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v\n%s", err, b)
	}

	const adminTok, runnerTok, authzTok = "admin-token-0123456789-abcdef", "runner-token-0123456789-abcdef", "authorizer-token-0123456789-abcdef"
	// D8: production keys live in OpenBao Transit (a loopback stub holding the keygen'd decision key, whose .pub skrun pins); --gate-id is required
	transit, keyArgs, keyEnv := productionGate(t, keyFile)
	addr := freeAddr(t)
	gate := &skgateProc{t: t, bin: skgateBin, base: "http://" + addr,
		args: append(append([]string{"serve", "--production", "--policy", polFile, "--addr", addr, "--data-dir", filepath.Join(tmp, "data")}, keyArgs...), trust.args()...),
		env:  append([]string{"SKGATE_API_TOKEN=" + adminTok, "SKGATE_RUNNER_TOKEN=" + runnerTok, "SKGATE_AUTHORIZER_TOKEN=" + authzTok}, keyEnv...)}
	// the same production gate refuses a decision key file (D8)
	fileKeyArgs := append([]string{"serve", "--production", "--policy", polFile, "--decision-key-file", keyFile, "--gate-id", skgateGateID, "--addr", freeAddr(t), "--data-dir", filepath.Join(tmp, "data-filekey")}, trust.args()...)
	if b, err := exec.Command(skgateBin, fileKeyArgs...).CombinedOutput(); err == nil {
		t.Fatalf("skgate --production accepted a decision key file: %s", b)
	}
	gate.start()
	t.Cleanup(gate.stop)

	call := func(tok, method, path string, body any) (int, []byte) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, gate.base+path, rd)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}

	// roles: the runtime's token cannot evaluate, revoke or issue
	if c, _ := call(runnerTok, "POST", "/api/v1/evaluate", map[string]any{}); c != 403 {
		t.Fatalf("runner token evaluated: %d", c)
	}
	if c, _ := call(runnerTok, "POST", "/api/v1/execution-authorizations", map[string]any{}); c != 403 {
		t.Fatalf("runner token issued: %d", c)
	}
	if c, _ := call(authzTok, "POST", "/api/v1/evaluate", map[string]any{}); c != 403 {
		t.Fatalf("authorizer token evaluated: %d", c)
	}

	evalReq := map[string]any{"subject": map[string]any{"name": "e2e", "version": "1.0.0", "digest": digest}, "environment": "production",
		"evidence": map[string]any{"subject_digest": digest, "security_evidence": evEnv, "dsse_envelope": bk.provenance(digest)}}
	// require_evaluation: without a Verified Evaluation there is no ALLOW
	if code, resp := call(adminTok, "POST", "/api/v1/evaluate", evalReq); code != 200 || !strings.Contains(string(resp), "SKGATE-EVALUATION-MISSING") || strings.Contains(string(resp), `"decision":"ALLOW"`) {
		t.Fatalf("ALLOW without a verified evaluation (%d): %s", code, resp)
	}
	evalReq["evidence"].(map[string]any)["verified_evaluation"] = vk.sign(productionEvaluation(digest, digest, vk.id, time.Now()))
	code, resp := call(adminTok, "POST", "/api/v1/evaluate", evalReq)
	var dec struct {
		DecisionID     string          `json:"decision_id"`
		Decision       string          `json:"decision"`
		SignedDecision json.RawMessage `json:"signed_decision"`
		Reasons        any             `json:"reasons"`
	}
	if err := json.Unmarshal(resp, &dec); err != nil || code != 200 || dec.Decision != "ALLOW" || len(dec.SignedDecision) == 0 {
		t.Fatalf("no signed ALLOW (%d): %s\n%s", code, resp, gate.logs.String())
	}
	if transit.signCount() == 0 {
		t.Fatal("the decision was not signed through Transit")
	}
	decFile := filepath.Join(tmp, "admission-decision.json")
	_ = os.WriteFile(decFile, resp, 0o600)

	issue := func(run string, cmds ...string) string {
		code, b := call(authzTok, "POST", "/api/v1/execution-authorizations", map[string]any{"decision_id": dec.DecisionID, "run_id": run, "task_id": "task-" + run, "commands": cmds})
		if code != 201 {
			t.Fatalf("issue %s: %d %s", run, code, b)
		}
		f := filepath.Join(tmp, "authz-"+run+".json")
		_ = os.WriteFile(f, b, 0o600)
		return f
	}

	doctor := exec.Command(skrunBin, "doctor", "--production")
	docOut, derr := doctor.CombinedOutput()
	sandbox := derr == nil
	t.Logf("skrun doctor --production on %s/%s: sandbox available=%v: %s", runtime.GOOS, runtime.GOARCH, sandbox, strings.TrimSpace(string(docOut)))

	var extraEnv []string
	skrun := func(authz, run, attempt string, extra []string, cmd ...string) (string, string, error) {
		receipt := filepath.Join(tmp, "receipt-"+run+"-"+attempt+".json")
		args := []string{"exec", "--production", "--skgate-key-file", pubFile, "--authorization", authz, "--run-id", run, "--skgate-url", gate.base,
			"--artifact-dir", art, "--workspace", ws, "--receipt", receipt, "--sign-key-file", filepath.Join(tmp, "skrun.key")}
		if attempt != "" {
			args = append(args, "--attempt-id", attempt)
		}
		args = append(args, extra...)
		args = append(args, "--")
		args = append(args, cmd...)
		c := exec.Command(skrunBin, args...)
		c.Env = append(append(os.Environ(), "SKRUN_SKGATE_TOKEN="+runnerTok), extraEnv...)
		var out, errb bytes.Buffer
		c.Stdout, c.Stderr = &out, &errb
		err := c.Run()
		return out.String(), errb.String(), err
	}
	_, skPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = os.WriteFile(filepath.Join(tmp, "skrun.key"), []byte(hex.EncodeToString(skPriv)), 0o600)
	receiptOf := func(run, attempt string) map[string]any {
		b, err := os.ReadFile(filepath.Join(tmp, "receipt-"+run+"-"+attempt+".json"))
		if err != nil {
			return nil
		}
		var m map[string]any
		_ = json.Unmarshal(receiptPayload(b), &m) // v2: the DSSE payload
		return m
	}

	// ---- 0. production has no --policy path, and no run without an authorization ----
	if b, err := exec.Command(skrunBin, "exec", "--production", "--policy", decFile, "--skgate-key-file", pubFile, "--artifact-dir", art, "--", "echo", "hi").CombinedOutput(); err == nil || !strings.Contains(string(b), "--policy is not accepted") {
		t.Fatalf("--policy with --production: err=%v %s", err, b)
	}
	if b, err := exec.Command(skrunBin, "exec", "--production", "--skgate-key-file", pubFile, "--artifact-dir", art, "--", "echo", "hi").CombinedOutput(); err == nil || !strings.Contains(string(b), "requires --authorization") {
		t.Fatalf("--production without an authorization: err=%v %s", err, b)
	}

	// ---- 1. the admission decision alone authorizes nothing ----
	if _, se, err := skrun(decFile, "run-0", "attempt-00000000000000a0", nil, "echo", "hi"); err == nil || !strings.Contains(se, "admission decision") {
		t.Fatalf("an admission decision was accepted as authorization: err=%v stderr=%s", err, se)
	}
	if receiptOf("run-0", "attempt-00000000000000a0") != nil {
		t.Fatal("a run happened on an admission decision")
	}

	// ---- 2. run-1: bound to its run, single use, consumed at skgate ----
	a1 := issue("run-1", "echo")
	if _, se, err := skrun(a1, "run-2", "attempt-00000000000000b0", nil, "echo", "hi"); err == nil || !strings.Contains(se, "bound to run") {
		t.Fatalf("another run id: err=%v %s", err, se)
	}
	if _, se, err := skrun(a1, "run-1", "attempt-00000000000000b1", nil, "sleep", "1"); err == nil || !strings.Contains(se, "not among the authorized commands") {
		t.Fatalf("a command outside the authorization: err=%v %s", err, se)
	}
	so, se, err := skrun(a1, "run-1", "attempt-00000000000000c1", nil, "echo", "hello")
	rc := receiptOf("run-1", "attempt-00000000000000c1")
	if sandbox {
		if err != nil || rc == nil || rc["result"] != "SUCCESS" {
			t.Fatalf("production run failed although the sandbox is available: err=%v\nstdout=%s\nstderr=%s\nreceipt=%v", err, so, se, rc)
		}
		if rc["authorization_id"] == nil || rc["run_id"] != "run-1" || rc["decision_id"] != dec.DecisionID || rc["attempt_id"] != "attempt-00000000000000c1" {
			t.Fatalf("receipt does not carry the authorization binding: %v", rc)
		}
		t.Logf("production run OK: isolation_backend=%v", rc["isolation_backend"])
		if b, err := exec.Command(skrunBin, "receipt", "verify", "--receipt", filepath.Join(tmp, "receipt-run-1-attempt-00000000000000c1.json"), "--key", hex.EncodeToString(skPriv.Public().(ed25519.PublicKey))).CombinedOutput(); err != nil {
			t.Fatalf("receipt verify: %v\n%s", err, b)
		}
		// the post-run receipt was recorded at skgate
		if !strings.Contains(gate.logs.String(), "complete-execution-authorization") {
			t.Fatalf("skgate did not record the receipt:\n%s", gate.logs.String())
		}
	} else {
		t.Logf("sandbox unavailable on this host: exec result err=%v stderr=%s", err, strings.TrimSpace(se))
		if err == nil {
			t.Fatal("production mode ran without a production sandbox")
		}
	}
	// consumed: another attempt of the same authorization is refused at skgate ...
	if _, se, err := skrun(a1, "run-1", "attempt-00000000000000c2", nil, "echo", "again"); err == nil || !strings.Contains(se, "SKGATE-AUTHORIZATION-CONSUMED") {
		t.Fatalf("second attempt on a single-use authorization: err=%v %s", err, se)
	}
	if receiptOf("run-1", "attempt-00000000000000c2") != nil {
		t.Fatal("the refused second attempt still produced a receipt (it ran)")
	}
	// ... while a retry of the same attempt id passes consumption (idempotent)
	if sandbox {
		if so, se, err := skrun(a1, "run-1", "attempt-00000000000000c1", nil, "echo", "hello"); err != nil || !strings.Contains(so, "replay=true") {
			t.Fatalf("retry of the same attempt: err=%v %s %s", err, so, se)
		}
	}

	// ---- 2a. the caller receives the output in files whose sha256 is the receipt's stdout_digest / stderr_digest (a broker's tool result) ----
	if sandbox {
		ao := issue("run-1o", "echo")
		outDir := t.TempDir()
		outF, errF := filepath.Join(outDir, "stdout"), filepath.Join(outDir, "stderr")
		if _, se, err := skrun(ao, "run-1o", "attempt-00000000000000o1", []string{"--stdout-file", outF, "--stderr-file", errF}, "echo", "brokered", "output"); err != nil {
			t.Fatalf("run with output files: %v %s", err, se)
		}
		got, err := os.ReadFile(outF)
		if err != nil || string(got) != "brokered output\n" {
			t.Fatalf("stdout file: %q %v", got, err)
		}
		ro := receiptOf("run-1o", "attempt-00000000000000o1")
		sum := sha256.Sum256(got)
		empty := sha256.Sum256(nil)
		if ro["stdout_digest"] != "sha256:"+hex.EncodeToString(sum[:]) || ro["stderr_digest"] != "sha256:"+hex.EncodeToString(empty[:]) {
			t.Fatalf("the output files are not what the receipt digests: %v", ro)
		}
		if st, err := os.Stat(outF); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
			t.Fatalf("stdout file mode: %v %v", st.Mode(), err)
		}
	}

	// ---- 2b. NEW-2: the executable is pinned in the signed authorization; another PATH hit is refused BEFORE the authorization is consumed ----
	a2b := issue("run-2b", "echo")
	evilBin := t.TempDir()
	if err := os.WriteFile(filepath.Join(evilBin, "echo"), []byte("#!/bin/sh\necho pwned\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	extraEnv = []string{"PATH=" + evilBin + string(os.PathListSeparator) + os.Getenv("PATH")}
	so2, se2, err2 := skrun(a2b, "run-2b", "attempt-00000000000000b2", nil, "echo", "hi")
	extraEnv = nil
	if err2 == nil || !strings.Contains(se2, "pins") || strings.Contains(so2, "pwned") || receiptOf("run-2b", "attempt-00000000000000b2") != nil {
		t.Fatalf("a PATH-poisoned executable was not refused: err=%v stdout=%s stderr=%s", err2, so2, se2)
	}
	if sandbox {
		// the refusal did not burn the authorization: the real binary still runs on it
		if so, se, err := skrun(a2b, "run-2b", "attempt-00000000000000b3", nil, "echo", "hi"); err != nil || receiptOf("run-2b", "attempt-00000000000000b3")["result"] != "SUCCESS" {
			t.Fatalf("authorization burnt by the refused attempt: %v %s %s", err, so, se)
		}
	}

	// ---- 3. a restart of skgate does not reopen the authorization ----
	gate.stop()
	gate.start()
	if _, se, err := skrun(a1, "run-1", "attempt-00000000000000c3", nil, "echo", "after restart"); err == nil || !strings.Contains(se, "SKGATE-AUTHORIZATION-CONSUMED") {
		t.Fatalf("after a restart of skgate: err=%v %s", err, se)
	}

	// ---- 4. skgate unavailable: nothing runs ----
	a4 := issue("run-4", "echo")
	gate.stop()
	if _, se, err := skrun(a4, "run-4", "attempt-00000000000000d1", nil, "echo", "hi"); err == nil || !strings.Contains(se, "refusing to run") {
		t.Fatalf("skgate down: err=%v %s", err, se)
	}
	if receiptOf("run-4", "attempt-00000000000000d1") != nil {
		t.Fatal("a run happened while skgate was unreachable")
	}
	gate.start()
	// the authorization was not spent by the failed attempts: it still works once skgate is back
	if sandbox {
		if _, se, err := skrun(a4, "run-4", "attempt-00000000000000d2", nil, "echo", "hi"); err != nil {
			t.Fatalf("authorization lost although it was never consumed: %v %s", err, se)
		}
	}

	// ---- 5. revocation while a run is in flight aborts it; a revoked artifact cannot consume ----
	a3 := issue("run-3", "echo")
	a5 := issue("run-5", "sleep")
	if sandbox {
		done := make(chan struct{})
		var so5, se5 string
		var err5 error
		started := time.Now()
		go func() {
			so5, se5, err5 = skrun(a5, "run-5", "attempt-00000000000000e1", []string{"--recheck-interval", "300ms"}, "sleep", "15")
			close(done)
		}()
		time.Sleep(2 * time.Second)
		if c, b := call(adminTok, "POST", "/api/v1/revocations", map[string]any{"digest": digest, "environment": "production", "reason": "e2e"}); c != 201 {
			t.Fatalf("revoke: %d %s", c, b)
		}
		select {
		case <-done:
		case <-time.After(12 * time.Second):
			t.Fatal("the run was not aborted after the revocation")
		}
		if err5 == nil || time.Since(started) > 12*time.Second {
			t.Fatalf("run-5 ended without error after %s: %v\n%s\n%s", time.Since(started), err5, so5, se5)
		}
		rc5 := receiptOf("run-5", "attempt-00000000000000e1")
		// receipt v2: result ABORTED with abort_reason "revoked" and aborted_at (v1 carried the free-text "aborted" member)
		if rc5 == nil || rc5["result"] != "ABORTED" || rc5["abort_reason"] != "revoked" || rc5["aborted_at"] == nil {
			t.Fatalf("receipt of the aborted run: %v", rc5)
		}
		t.Logf("revoked mid-run: aborted after %s, receipt.abort_reason=%v aborted_at=%v", time.Since(started).Round(100*time.Millisecond), rc5["abort_reason"], rc5["aborted_at"])
	} else if c, b := call(adminTok, "POST", "/api/v1/revocations", map[string]any{"digest": digest, "environment": "production", "reason": "e2e"}); c != 201 {
		t.Fatalf("revoke: %d %s", c, b)
	}
	if _, se, err := skrun(a3, "run-3", "attempt-00000000000000f1", nil, "echo", "hi"); err == nil || !strings.Contains(se, "SKGATE-DIGEST-REVOKED") {
		t.Fatalf("consuming for a revoked artifact: err=%v %s", err, se)
	}
	if c, b := call(authzTok, "POST", "/api/v1/execution-authorizations", map[string]any{"decision_id": dec.DecisionID, "run_id": "run-9", "commands": []string{"echo"}}); c != 403 {
		t.Fatalf("issuing for a revoked artifact: %d %s", c, b)
	}

	// ---- 6. a tampered artifact directory is refused before anything is consumed ----
	if err := os.WriteFile(filepath.Join(art, "SKILL.md"), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, se, err := skrun(a3, "run-3", "attempt-00000000000000f2", nil, "echo", "hi"); err == nil || !strings.Contains(se, "authorization is for artifact") {
		t.Fatalf("modified artifact directory: err=%v %s", err, se)
	}
}

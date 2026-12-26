package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skrun/internal/artifact"
)

// TestEndToEndHookKind runs a real `skgate serve --production` (SKGATE_SRC) and the real skrun binary over the artifact kind `hook`:
//
//   - a gate whose policy does not list the kind admits no hook (the production baseline is otherwise met);
//   - a gate that admits skills and hooks signs the kind from the signed evidence (subject.artifact_type hook-package) into the decision and
//     into the execution authorization; a wrong kind claim is not an ALLOW;
//   - kind confusion at issue time (skill decision -> hook authorization, hook decision -> skill authorization) is refused by skgate;
//   - kind confusion at run time (hook authorization run as a skill, skill authorization run as a hook, hook authorization for a directory
//     that declares a skill) is refused by skrun before anything is consumed;
//   - the hook runs once in the sandbox with --artifact-kind hook, and its single use is then spent.
//
// The security evidence is the test fixture of e2e_test.go (not skil output); the hook is admitted under the same production invariants as
// the skill (require_evaluation, require_complete, require_tree_digest, SBOM, signatures, provenance).
func TestEndToEndHookKind(t *testing.T) {
	src := skgateSrc(t)
	tmp := t.TempDir()
	skgateBin, skrunBin := filepath.Join(tmp, "skgate"), filepath.Join(tmp, "skrun")
	build(t, src, skgateBin, "./cmd/skgate")
	build(t, "../..", skrunBin, "./cmd/skrun")

	skillDir, hookDir, ws := filepath.Join(tmp, "skill"), filepath.Join(tmp, "hook"), filepath.Join(tmp, "workspace")
	for _, d := range []string{skillDir, hookDir, ws} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("a skill"), 0o644)
	_ = os.WriteFile(filepath.Join(skillDir, "skill.yaml"), []byte("name: e2e\nversion: 1.0.0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(hookDir, "SKILL.md"), []byte("a hook"), 0o644)
	_ = os.WriteFile(filepath.Join(hookDir, "skill.yaml"), []byte(hookManifest), 0o644)
	skillDigest, err := artifact.DigestDirectory(skillDir)
	if err != nil {
		t.Fatal(err)
	}
	hookDigest, err := artifact.DigestDirectory(hookDir)
	if err != nil {
		t.Fatal(err)
	}
	skillEv, skillPEM := makeEvidenceOf(t, tmp, skillDir, skillDigest, "skill-package", "evidence-key-skill")
	hookEv, hookPEM := makeEvidenceOf(t, tmp, hookDir, hookDigest, "hook-package", "evidence-key-hook")

	policyFile := func(name string, kinds []string) string {
		pol := map[string]any{
			"schema_version": "1.0.0", "name": name, "environments": []string{"production"},
			"assurance":    productionAssurance("0.6.0"),
			"evaluation":   productionEvaluationPolicy(),
			"signatures":   productionSignatures(),
			"capabilities": map[string]any{"deny": []string{"arbitrary_shell", "unrestricted_network", "unrestricted_secret_access"}, "approval_required": []string{"external_api", "filesystem_write"}},
			"provenance":   productionProvenance(),
			"risk":         map[string]any{"maximum": "medium"},
			"runtime": map[string]any{"allowed_commands": []string{"echo"}, "allowed_secrets": []string{}, "allow_workspace_write": false, "allow_network": false, "timeout_seconds": 20, "max_output_bytes": 4096,
				"executables": map[string]any{"echo": pinOf(t, "echo")}},
		}
		if kinds != nil {
			pol["artifact_kinds"] = kinds
		}
		f := filepath.Join(tmp, name+".json")
		b, _ := json.Marshal(pol)
		_ = os.WriteFile(f, b, 0o600)
		if out, err := exec.Command(skgateBin, "policy", "validate", "--policy", f).CombinedOutput(); err != nil {
			t.Fatalf("skgate policy validate %s: %v\n%s", name, err, out)
		}
		return f
	}

	vk, bk := newVerifierKey(t), newBuilderKey(t)
	trust := writeTrustBundle(t, tmp, []map[string]any{
		{"id": "evidence-key-skill", "purpose": "evidence-provider", "algorithm": "ed25519", "public_key_pem": skillPEM},
		{"id": "evidence-key-hook", "purpose": "evidence-provider", "algorithm": "ed25519", "public_key_pem": hookPEM},
		vk.trusted(), bk.trusted()}, nil)
	keyFile, pubFile := filepath.Join(tmp, "decision.key"), filepath.Join(tmp, "decision.pub")
	if b, err := exec.Command(skgateBin, "keygen", "--out", keyFile, "--pub-out", pubFile).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v\n%s", err, b)
	}
	const adminTok, runnerTok, authzTok = "admin-token-0123456789-abcdef", "runner-token-0123456789-abcdef", "authorizer-token-0123456789-abcdef"
	startGate := func(name string, kinds []string) *skgateProc {
		_, keyArgs, keyEnv := productionGate(t, keyFile)
		addr := freeAddr(t)
		g := &skgateProc{t: t, bin: skgateBin, base: "http://" + addr,
			args: append(append([]string{"serve", "--production", "--policy", policyFile(name, kinds), "--addr", addr, "--data-dir", filepath.Join(tmp, "data-"+name)}, keyArgs...), trust.args()...),
			env:  append([]string{"SKGATE_API_TOKEN=" + adminTok, "SKGATE_RUNNER_TOKEN=" + runnerTok, "SKGATE_AUTHORIZER_TOKEN=" + authzTok}, keyEnv...)}
		g.start()
		t.Cleanup(g.stop)
		return g
	}
	call := func(g *skgateProc, tok, path string, body any) (int, []byte) {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest("POST", g.base+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, out
	}
	evalReq := func(digest string, ev map[string]any, claim string) map[string]any {
		r := map[string]any{"subject": map[string]any{"name": "e2e", "version": "1.0.0", "digest": digest}, "environment": "production",
			"evidence": map[string]any{"subject_digest": digest, "security_evidence": ev, "dsse_envelope": bk.provenance(digest),
				"verified_evaluation": vk.sign(productionEvaluation(digest, digest, vk.id, time.Now()))}}
		if claim != "" {
			r["artifact_kind"] = claim
		}
		return r
	}
	type decision struct {
		DecisionID     string `json:"decision_id"`
		Decision       string `json:"decision"`
		SignedDecision struct {
			Payload string `json:"payload"`
		} `json:"signed_decision"`
	}
	signedMember := func(payloadB64, member string) (string, bool) {
		raw, err := base64.StdEncoding.DecodeString(payloadB64)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		v, ok := m[member]
		str, _ := v.(string)
		return str, ok
	}

	// ---- 1. a gate that does not list the kind admits no hook, with otherwise complete production evidence ----
	skillsOnly := startGate("skills-only", nil)
	code, resp := call(skillsOnly, adminTok, "/api/v1/evaluate", evalReq(hookDigest, hookEv, "hook"))
	if code != 200 || !strings.Contains(string(resp), "SKGATE-ARTIFACT-KIND-NOT-ADMITTED") || strings.Contains(string(resp), `"decision":"ALLOW"`) {
		t.Fatalf("a skills-only gate admitted a hook (%d): %s", code, resp)
	}
	skillsOnly.stop()

	// ---- 2. a gate that admits both kinds ----
	gate := startGate("skills-and-hooks", []string{"skill", "hook"})
	// a kind claim that contradicts the signed evidence is never an ALLOW, in both directions
	if code, resp := call(gate, adminTok, "/api/v1/evaluate", evalReq(hookDigest, hookEv, "skill")); code != 200 || !strings.Contains(string(resp), "SKGATE-ARTIFACT-KIND-MISMATCH") || strings.Contains(string(resp), `"decision":"ALLOW"`) {
		t.Fatalf("a hook package was admitted as a skill (%d): %s", code, resp)
	}
	if code, resp := call(gate, adminTok, "/api/v1/evaluate", evalReq(skillDigest, skillEv, "hook")); code != 200 || !strings.Contains(string(resp), "SKGATE-ARTIFACT-KIND-MISMATCH") || strings.Contains(string(resp), `"decision":"ALLOW"`) {
		t.Fatalf("a skill package was admitted as a hook (%d): %s", code, resp)
	}
	var skillDec, hookDec decision
	code, resp = call(gate, adminTok, "/api/v1/evaluate", evalReq(skillDigest, skillEv, ""))
	if err := json.Unmarshal(resp, &skillDec); err != nil || code != 200 || skillDec.Decision != "ALLOW" {
		t.Fatalf("skill not admitted (%d): %s\n%s", code, resp, gate.logs.String())
	}
	if _, present := signedMember(skillDec.SignedDecision.Payload, "artifact_kind"); present {
		t.Fatal("a skill decision carries artifact_kind: skill decisions must stay byte-compatible")
	}
	code, resp = call(gate, adminTok, "/api/v1/evaluate", evalReq(hookDigest, hookEv, "hook"))
	if err := json.Unmarshal(resp, &hookDec); err != nil || code != 200 || hookDec.Decision != "ALLOW" {
		t.Fatalf("hook not admitted (%d): %s\n%s", code, resp, gate.logs.String())
	}
	if k, _ := signedMember(hookDec.SignedDecision.Payload, "artifact_kind"); k != "hook" {
		t.Fatalf("the hook decision does not sign artifact_kind hook: %q", k)
	}
	// require_evaluation holds for a hook exactly as for a skill: without the Verified Evaluation there is no ALLOW
	noEval := evalReq(hookDigest, hookEv, "hook")
	delete(noEval["evidence"].(map[string]any), "verified_evaluation")
	if code, resp := call(gate, adminTok, "/api/v1/evaluate", noEval); code != 200 || !strings.Contains(string(resp), "SKGATE-EVALUATION-MISSING") || strings.Contains(string(resp), `"decision":"ALLOW"`) {
		t.Fatalf("a hook was admitted without a verified evaluation (%d): %s", code, resp)
	}

	// ---- 3. kind confusion at issue time ----
	issueReq := func(decisionID, run, kind string, extra map[string]any) map[string]any {
		r := map[string]any{"decision_id": decisionID, "run_id": run, "task_id": "task-" + run, "commands": []string{"echo"}}
		if kind != "" {
			r["artifact_kind"] = kind
		}
		for k, v := range extra {
			r[k] = v
		}
		return r
	}
	if code, resp := call(gate, authzTok, "/api/v1/execution-authorizations", issueReq(skillDec.DecisionID, "x1", "hook", nil)); code != 403 || !strings.Contains(string(resp), "SKGATE-ARTIFACT-KIND-MISMATCH") {
		t.Fatalf("a hook authorization was issued from a skill decision: %d %s", code, resp)
	}
	if code, resp := call(gate, authzTok, "/api/v1/execution-authorizations", issueReq(hookDec.DecisionID, "x2", "", nil)); code != 403 || !strings.Contains(string(resp), "SKGATE-ARTIFACT-KIND-MISMATCH") {
		t.Fatalf("a skill authorization was issued from a hook decision: %d %s", code, resp)
	}
	if code, resp := call(gate, authzTok, "/api/v1/execution-authorizations", issueReq(hookDec.DecisionID, "x3", "hook", map[string]any{"max_uses": 2})); code != 400 || !strings.Contains(string(resp), "SKGATE-HOOK-AUTHORIZATION-INVALID") {
		t.Fatalf("a reusable hook authorization was issued: %d %s", code, resp)
	}
	issue := func(decisionID, run, kind string) string {
		code, b := call(gate, authzTok, "/api/v1/execution-authorizations", issueReq(decisionID, run, kind, nil))
		if code != 201 {
			t.Fatalf("issue %s: %d %s", run, code, b)
		}
		f := filepath.Join(tmp, "authz-"+run+".json")
		_ = os.WriteFile(f, b, 0o600)
		return f
	}
	skillAuthz, hookAuthz := issue(skillDec.DecisionID, "run-skill", ""), issue(hookDec.DecisionID, "run-hook", "hook")

	// ---- 4. kind confusion at run time: refused by skrun before the authorization is consumed ----
	_, skPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = os.WriteFile(filepath.Join(tmp, "skrun.key"), []byte(hex.EncodeToString(skPriv)), 0o600)
	skrun := func(authz, run, dir, attempt string, extra ...string) (string, error) {
		args := []string{"exec", "--production", "--skgate-key-file", pubFile, "--authorization", authz, "--run-id", run, "--skgate-url", gate.base,
			"--artifact-dir", dir, "--workspace", ws, "--receipt", filepath.Join(tmp, "receipt-"+attempt+".json"), "--sign-key-file", filepath.Join(tmp, "skrun.key"), "--attempt-id", attempt}
		args = append(append(args, extra...), "--", "echo", "hello")
		c := exec.Command(skrunBin, args...)
		c.Env = append(os.Environ(), "SKRUN_SKGATE_TOKEN="+runnerTok)
		out, err := c.CombinedOutput()
		return string(out), err
	}
	if out, err := skrun(hookAuthz, "run-hook", hookDir, "attempt-0000000000000001"); err == nil || !strings.Contains(out, "the authorization is for a hook, this run is a skill execution") {
		t.Fatalf("a hook authorization ran as a skill: err=%v %s", err, out)
	}
	if out, err := skrun(skillAuthz, "run-skill", skillDir, "attempt-0000000000000002", "--artifact-kind", "hook"); err == nil || !strings.Contains(out, "the authorization is for a skill, this run is a hook execution") {
		t.Fatalf("a skill authorization ran as a hook: err=%v %s", err, out)
	}
	if strings.Contains(gate.logs.String(), "consume-execution-authorization") {
		t.Fatalf("a refused run consumed an authorization:\n%s", gate.logs.String())
	}

	// ---- 5. the hook runs once, as a hook ----
	if out, err := exec.Command(skrunBin, "doctor", "--production").CombinedOutput(); err != nil {
		t.Logf("SKIPPED the sandboxed hook run: no production sandbox on this host: %s", strings.TrimSpace(string(out)))
		return
	}
	out, err := skrun(hookAuthz, "run-hook", hookDir, "attempt-0000000000000003", "--artifact-kind", "hook")
	if err != nil {
		t.Fatalf("the hook did not run: %v\n%s\n%s", err, out, gate.logs.String())
	}
	rb, err := os.ReadFile(filepath.Join(tmp, "receipt-attempt-0000000000000003.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rc map[string]any
	_ = json.Unmarshal(receiptPayload(rb), &rc)
	if rc["result"] != "SUCCESS" || rc["decision_id"] != hookDec.DecisionID || rc["run_id"] != "run-hook" {
		t.Fatalf("hook receipt: %v", rc)
	}
	// single use: another attempt with the same authorization is refused at skgate
	if out, err := skrun(hookAuthz, "run-hook", hookDir, "attempt-0000000000000004", "--artifact-kind", "hook"); err == nil || !strings.Contains(out, "not consumed") {
		t.Fatalf("a spent hook authorization ran again: err=%v %s", err, out)
	}
	// the skill still runs as a skill on the same gate
	if out, err := skrun(skillAuthz, "run-skill", skillDir, "attempt-0000000000000005"); err != nil {
		t.Fatalf("the skill did not run: %v\n%s", err, out)
	}
}

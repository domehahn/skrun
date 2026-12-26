package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skrun/internal/artifact"
)

// End-to-end with REAL evidence (S-18, S-19): `skil evidence emit` over a package built by `skil package build`, evaluated by a real
// `skgate serve --production`, run by the real `skrun exec --production --package`. Nothing in the chain is a fixture except the policy and the
// keys the test generates. Checkouts: $SKGATE_SRC and $SKIL_SRC (default ../skgate and ../skil next to this repository); the test is skipped,
// with a message, when either is missing.
//
// Production invariants (skgate main): the policy keeps require_complete, require_evaluation and require_tree_digest true. skil derives the
// `evaluation` check (and so complete=true) from a skeval Verified Evaluation, and skgate verifies the same Verified Evaluation again. What this
// test does NOT do: run skeval. The Verified Evaluation is a test vector signed by a test evaluation-verifier key (skgate's and skil's documented
// test pattern, see skgate_production_helper_test.go), because a real production evaluation needs the ADP agent harness with an attested provider
// model. Everything else (skil package, signature, provenance, evidence, skgate, skrun) is the real binary.

func skilSrc(t *testing.T) string {
	t.Helper()
	dir := os.Getenv("SKIL_SRC")
	if dir == "" {
		dir = filepath.Join("..", "..", "..", "skil")
	}
	if st, err := os.Stat(filepath.Join(dir, "cmd", "skil", "main.go")); err != nil || st.IsDir() {
		t.Skipf("SKIPPED: no skil checkout at %q (set SKIL_SRC); the real-evidence end-to-end test did not run", dir)
	}
	return dir
}

func mustRun(t *testing.T, bin string, args ...string) string {
	t.Helper()
	c := exec.Command(bin, args...)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		t.Fatalf("%s %v: %v\n%s%s", filepath.Base(bin), args, err, out.String(), errb.String())
	}
	return out.String()
}

type skilKey struct{ ID, Pub, File string }

func skilKeygen(t *testing.T, skil, file string) skilKey {
	t.Helper()
	var k struct {
		KeyID  string `json:"key_id"`
		Public string `json:"public_key"`
	}
	if err := json.Unmarshal([]byte(mustRun(t, skil, "keygen", "--output", file)), &k); err != nil || k.KeyID == "" {
		t.Fatalf("skil keygen: %v", err)
	}
	return skilKey{k.KeyID, k.Public, file}
}

func pubPEM(t *testing.T, b64 string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		t.Fatalf("public key: %v", err)
	}
	der, _ := x509.MarshalPKIXPublicKey(ed25519.PublicKey(raw))
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func TestEndToEndRealSkilEvidence(t *testing.T) {
	gateSrc, skilDir := skgateSrc(t), skilSrc(t)
	tmp := t.TempDir()
	skgateBin, skrunBin, skilBin := filepath.Join(tmp, "skgate"), filepath.Join(tmp, "skrun"), filepath.Join(tmp, "skil")
	build(t, gateSrc, skgateBin, "./cmd/skgate")
	build(t, "../..", skrunBin, "./cmd/skrun")
	build(t, skilDir, skilBin, "./cmd/skil")

	// ---- skil: a real package, signed by an AUTHOR key, evidence signed by a different EVIDENCE key ----
	pkg := filepath.Join(tmp, "skill.tgz")
	var built struct {
		Sha string `json:"package_sha256"`
	}
	_ = json.Unmarshal([]byte(mustRun(t, skilBin, "package", "build", filepath.Join(skilDir, "tests", "fixtures", "clean-skill"), "--output", pkg)), &built)
	pkgDigest := "sha256:" + built.Sha
	author := skilKeygen(t, skilBin, filepath.Join(tmp, "author.pem"))
	evk := skilKeygen(t, skilBin, filepath.Join(tmp, "evidence.pem"))
	builder := skilKeygen(t, skilBin, filepath.Join(tmp, "builder.pem")) // signs the in-toto provenance; skgate trusts it as purpose builder
	authorKeys := filepath.Join(tmp, "author-keys.json")
	ab, _ := json.Marshal(map[string]string{author.ID: author.Pub, builder.ID: builder.Pub})
	_ = os.WriteFile(authorKeys, ab, 0o600)
	sig, prov, osv := filepath.Join(tmp, "package-signature.json"), filepath.Join(tmp, "provenance.json"), filepath.Join(tmp, "osv.json")
	mustRun(t, skilBin, "package", "sign", pkg, "--signing-key", author.File, "--output", sig)
	mustRun(t, skilBin, "provenance", "create", pkg, "--repository", "https://example.test/repo", "--commit", "0123456789abcdef", "--builder", "ci-builder", "--signing-key", builder.File, "--output", prov)
	_ = os.WriteFile(osv, []byte("{}"), 0o600)
	// the Verified Evaluation (test vector signed by a test evaluation-verifier key, see skgate_production_helper_test.go) is bound to the package
	// digest and to the package's tree digest; skil derives the evaluation check from it and skgate verifies it again
	treeDigest, err := artifact.DigestArchive(pkg)
	if err != nil {
		t.Fatal(err)
	}
	vk := newVerifierKey(t)
	ve := vk.sign(productionEvaluation(pkgDigest, treeDigest, vk.id, time.Now()))
	veFile, veKeys := filepath.Join(tmp, "verified-evaluation.dsse.json"), filepath.Join(tmp, "evaluation-verifier-keys.json")
	vb, _ := json.Marshal(ve)
	_ = os.WriteFile(veFile, vb, 0o600)
	vkb, _ := json.Marshal(map[string]string{vk.id: base64.StdEncoding.EncodeToString(vk.pub)})
	_ = os.WriteFile(veKeys, vkb, 0o600)
	evFile := filepath.Join(tmp, "evidence.dsse.json")
	mustRun(t, skilBin, "evidence", "emit", pkg, "--runner-id", "ci-runner-1", "--output", evFile, "--osv", "--osv-offline", "--osv-cache", osv, "--yara-builtin",
		"--trusted-keys", authorKeys, "--package-signature", sig, "--provenance", prov, "--signing-key", evk.File,
		"--verified-evaluation", veFile, "--evaluation-verifier-keys", veKeys)
	var evEnv map[string]any
	raw, _ := os.ReadFile(evFile)
	if err := json.Unmarshal(raw, &evEnv); err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Subject struct {
			Digest     string `json:"digest"`
			TreeDigest string `json:"tree_digest"`
		} `json:"subject"`
		Scan     struct{ Verdict string } `json:"scan"`
		Complete bool                     `json:"complete"`
	}
	pb, _ := base64.StdEncoding.DecodeString(evEnv["payload"].(string))
	_ = json.Unmarshal(pb, &payload)
	t.Logf("real skil evidence: subject=%s tree_digest=%s verdict=%s complete=%v", payload.Subject.Digest, payload.Subject.TreeDigest, payload.Scan.Verdict, payload.Complete)
	if payload.Subject.Digest != pkgDigest || payload.Subject.TreeDigest != treeDigest || payload.Scan.Verdict != "REVIEW" || !payload.Complete {
		t.Fatalf("unexpected evidence: %+v", payload)
	}

	// ---- the unpacked package is the directory skrun runs; its digest IS the signed tree digest ----
	art, ws := filepath.Join(tmp, "artifact"), filepath.Join(tmp, "workspace")
	_ = os.MkdirAll(art, 0o755)
	_ = os.MkdirAll(ws, 0o755)
	if b, err := exec.Command("tar", "-xzf", pkg, "-C", art).CombinedOutput(); err != nil {
		t.Fatalf("unpack: %v %s", err, b)
	}
	dirDigest, err := artifact.DigestDirectory(art)
	if err != nil {
		t.Fatal(err)
	}
	archDigest, err := artifact.DigestArchive(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if dirDigest != payload.Subject.TreeDigest || archDigest != dirDigest {
		t.Fatalf("S-18: skil's tree digest %s, skrun's directory digest %s, skrun's archive digest %s must be one value", payload.Subject.TreeDigest, dirDigest, archDigest)
	}

	// ---- skgate: policy with an approver, REVIEW needs approval, tree digest required ----
	apPub, apPriv, _ := ed25519.GenerateKey(nil)
	apPEM := pubPEM(t, base64.StdEncoding.EncodeToString(apPub))
	pol := map[string]any{
		"schema_version": "1.0.0", "name": "e2e-skil", "environments": []string{"production"},
		// every production invariant; REVIEW additionally needs a signed approval
		"assurance":    withReviewApproval(productionAssurance("0.1.0")),
		"evaluation":   productionEvaluationPolicy(),
		"signatures":   productionSignatures(),
		"capabilities": map[string]any{"deny": []string{"arbitrary_shell", "unrestricted_network", "unrestricted_secret_access"}, "approval_required": []string{"external_api", "filesystem_write"}},
		"provenance":   productionProvenance(),
		"risk":         map[string]any{"maximum": "medium"},
		"runtime": map[string]any{"allowed_commands": []string{"echo", "sleep"}, "allowed_secrets": []string{}, "allow_workspace_write": false, "allow_network": false, "timeout_seconds": 20, "max_output_bytes": 4096,
			"executables": map[string]any{"echo": pinOf(t, "echo")}},
	}
	trust := writeTrustBundle(t, tmp, []map[string]any{{"id": evk.ID, "purpose": "evidence-provider", "algorithm": "ed25519", "public_key_pem": pubPEM(t, evk.Pub)}, vk.trusted(),
		{"id": builder.ID, "purpose": "builder", "algorithm": "ed25519", "public_key_pem": pubPEM(t, builder.Pub)}},
		[]map[string]any{{"id": "alice", "algorithm": "ed25519", "public_key_pem": apPEM}})
	polFile := filepath.Join(tmp, "policy.json")
	pj, _ := json.Marshal(pol)
	_ = os.WriteFile(polFile, pj, 0o600)
	if b, err := exec.Command(skgateBin, "policy", "validate", "--policy", polFile).CombinedOutput(); err != nil {
		t.Fatalf("skgate policy validate: %v\n%s", err, b)
	}
	keyFile, pubFile := filepath.Join(tmp, "decision.key"), filepath.Join(tmp, "decision.pub")
	if b, err := exec.Command(skgateBin, "keygen", "--out", keyFile, "--pub-out", pubFile).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v\n%s", err, b)
	}
	const adminTok, runnerTok, authzTok = "admin-token-0123456789-abcdef", "runner-token-0123456789-abcdef", "authorizer-token-0123456789-abcdef"
	_, keyArgs, keyEnv := productionGate(t, keyFile) // D8: decision and evaluation-authorizer keys in (loopback) Transit, --gate-id
	addr := freeAddr(t)
	gate := &skgateProc{t: t, bin: skgateBin, base: "http://" + addr,
		args: append(append([]string{"serve", "--production", "--policy", polFile, "--addr", addr, "--data-dir", filepath.Join(tmp, "data")}, keyArgs...), trust.args()...),
		env:  append([]string{"SKGATE_API_TOKEN=" + adminTok, "SKGATE_RUNNER_TOKEN=" + runnerTok, "SKGATE_AUTHORIZER_TOKEN=" + authzTok}, keyEnv...)}
	gate.start()
	t.Cleanup(gate.stop)
	call := func(tok, method, path string, body any) (int, []byte) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, gate.base+path, rd)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, b
	}
	type decision struct {
		DecisionID     string          `json:"decision_id"`
		Decision       string          `json:"decision"`
		PolicyDigest   string          `json:"policy_digest"`
		SignedDecision json.RawMessage `json:"signed_decision"`
		Reasons        []struct{ Code string }
	}
	var provEnv map[string]any // the real skil in-toto provenance (DSSE), verified by skgate against the builder key (signatures/provenance.required)
	if pr, err := os.ReadFile(prov); err != nil || json.Unmarshal(pr, &provEnv) != nil {
		t.Fatalf("provenance: %v", err)
	}
	evidence := map[string]any{"subject_digest": pkgDigest, "security_evidence": evEnv, "verified_evaluation": ve, "dsse_envelope": provEnv}
	evaluate := func(approvals ...any) decision {
		req := map[string]any{"subject": map[string]any{"name": "safe-reviewer", "version": "1.0.0", "digest": pkgDigest}, "environment": "production",
			"evidence": evidence}
		if len(approvals) > 0 {
			req["approval_records"] = approvals
		}
		_, b := call(adminTok, "POST", "/api/v1/evaluate", req)
		var d decision
		if err := json.Unmarshal(b, &d); err != nil {
			t.Fatalf("evaluate: %v %s", err, b)
		}
		return d
	}
	hasReason := func(d decision, code string) bool {
		for _, r := range d.Reasons {
			if r.Code == code {
				return true
			}
		}
		return false
	}
	approval := func(policyDigest, digest string) map[string]any {
		ap, _ := json.Marshal(map[string]any{"approval_id": "ap-1", "subject_digest": digest, "environment": "production", "capability": "accept-review-verdict",
			"policy_digest": policyDigest, "approved_at": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339), "expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339)})
		const typ = "application/vnd.skgate.approval.v1+json"
		pae := append([]byte("DSSEv1 "+itoa(len(typ))+" "+typ+" "+itoa(len(ap))+" "), ap...)
		return map[string]any{"payloadType": typ, "payload": base64.StdEncoding.EncodeToString(ap),
			"signatures": []map[string]string{{"keyid": "alice", "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(apPriv, pae))}}}
	}

	// require_evaluation: the real evidence without the Verified Evaluation is no ALLOW, even with the approval below
	delete(evidence, "verified_evaluation")
	if d := evaluate(); d.Decision == "ALLOW" || !hasReason(d, "SKGATE-EVALUATION-MISSING") {
		t.Fatalf("no verified evaluation: %s %v", d.Decision, d.Reasons)
	}
	evidence["verified_evaluation"] = ve

	// S-19: REVIEW is not ALLOW ...
	d := evaluate()
	if d.Decision != "REVIEW_REQUIRED" || !hasReason(d, "SKGATE-REVIEW-APPROVAL-REQUIRED") || len(d.SignedDecision) != 0 {
		t.Fatalf("real REVIEW evidence: %s %v", d.Decision, d.Reasons)
	}
	// ... a wrong-digest approval is a refused attempt ...
	if bad := evaluate(approval(d.PolicyDigest, "sha256:"+strings.Repeat("c", 64))); bad.Decision != "DENY" || !hasReason(bad, "SKGATE-REVIEW-APPROVAL-INVALID") {
		t.Fatalf("wrong-digest approval: %s %v", bad.Decision, bad.Reasons)
	}
	// ... and a signed approval by the approver key allows it
	dec := evaluate(approval(d.PolicyDigest, pkgDigest))
	if dec.Decision != "ALLOW" || len(dec.SignedDecision) == 0 {
		t.Fatalf("approved REVIEW: %s %v", dec.Decision, dec.Reasons)
	}

	// execution authorization: artifact_digest = tree digest (skrun binds it), package_digest = the archive
	code, ab2 := call(authzTok, "POST", "/api/v1/execution-authorizations", map[string]any{"decision_id": dec.DecisionID, "run_id": "run-skil-1", "commands": []string{"echo"}})
	if code != 201 {
		t.Fatalf("issue: %d %s", code, ab2)
	}
	authzFile := filepath.Join(tmp, "authz.json")
	_ = os.WriteFile(authzFile, ab2, 0o600)
	var issued struct {
		Env struct{ Payload string } `json:"signed_authorization"`
	}
	_ = json.Unmarshal(ab2, &issued)
	var ap struct {
		ArtifactDigest string `json:"artifact_digest"`
		PackageDigest  string `json:"package_digest"`
		Executables    []struct{ Command, Path string }
	}
	pl, _ := base64.StdEncoding.DecodeString(issued.Env.Payload)
	_ = json.Unmarshal(pl, &ap)
	if ap.ArtifactDigest != dirDigest || ap.PackageDigest != pkgDigest || len(ap.Executables) != 1 {
		t.Fatalf("authorization: %s", pl)
	}

	_, skPriv, _ := ed25519.GenerateKey(nil)
	_ = os.WriteFile(filepath.Join(tmp, "skrun.key"), []byte(hex.EncodeToString(skPriv)), 0o600)
	doctor, derr := exec.Command(skrunBin, "doctor", "--production").CombinedOutput()
	sandbox := derr == nil
	t.Logf("sandbox available=%v %s", sandbox, strings.TrimSpace(string(doctor)))
	curAuthz, curCmd := authzFile, []string{"echo", "hello"}
	skrun := func(artDir, run, attempt string, extra ...string) (string, string, error) {
		args := []string{"exec", "--production", "--skgate-key-file", pubFile, "--authorization", curAuthz, "--run-id", run, "--skgate-url", gate.base,
			"--artifact-dir", artDir, "--workspace", ws, "--receipt", filepath.Join(tmp, "receipt-"+attempt+".json"), "--sign-key-file", filepath.Join(tmp, "skrun.key"),
			"--attempt-id", attempt}
		args = append(append(args, extra...), "--")
		args = append(args, curCmd...)
		c := exec.Command(skrunBin, args...)
		c.Env = append(os.Environ(), "SKRUN_SKGATE_TOKEN="+runnerTok)
		var out, errb bytes.Buffer
		c.Stdout, c.Stderr = &out, &errb
		err := c.Run()
		return out.String(), errb.String(), err
	}

	// negatives, all refused BEFORE consumption: another package's archive, an edited unpacked file
	other := filepath.Join(tmp, "other.tgz")
	writeOtherTGZ(t, other)
	if _, se, err := skrun(art, "run-skil-1", "attempt-skil-0000000001", "--package", other); err == nil || !strings.Contains(se, "--package") {
		t.Fatalf("another package's archive was accepted: err=%v %s", err, se)
	}
	// the SAME files in a different archive (other bytes, same tree): the package digest the authorization names no longer matches
	repack := filepath.Join(tmp, "repacked.tgz")
	if b, err := exec.Command("tar", "-czf", repack, "-C", art, ".").CombinedOutput(); err != nil {
		t.Fatalf("repack: %v %s", err, b)
	}
	if rd, _ := artifact.FileSHA256(repack); rd == pkgDigest {
		t.Fatal("test bug: the repacked archive is byte-identical")
	}
	if _, se, err := skrun(art, "run-skil-1", "attempt-skil-0000000004", "--package", repack); err == nil || !strings.Contains(se, "package") {
		t.Fatalf("an archive with another digest was accepted: err=%v %s", err, se)
	}
	edited := filepath.Join(tmp, "edited")
	if b, err := exec.Command("cp", "-R", art, edited).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	if err := os.WriteFile(filepath.Join(edited, "SKILL.md"), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, se, err := skrun(edited, "run-skil-1", "attempt-skil-0000000002", "--package", pkg); err == nil || !strings.Contains(se, "authorization is for artifact") {
		t.Fatalf("an edited unpacked file was accepted: err=%v %s", err, se)
	}

	// the real thing: real evidence -> real skgate -> real skrun --production on the unpacked package
	so, se, err := skrun(art, "run-skil-1", "attempt-skil-0000000003", "--package", pkg)
	if sandbox {
		rc, _ := os.ReadFile(filepath.Join(tmp, "receipt-attempt-skil-0000000003.json"))
		if err != nil || !strings.Contains(string(receiptPayload(rc)), `"result":"SUCCESS"`) {
			t.Fatalf("S-18: a real skil-evidenced package did not run in skrun: err=%v\n%s\n%s\n%s", err, so, se, rc)
		}
		t.Logf("real skil evidence ran in skrun --production: %s", strings.TrimSpace(so))
	} else if err == nil {
		t.Fatal("production mode ran without a production sandbox")
	}

	// NEW-2: a command whose binary the authorization does not pin is refused BEFORE consumption, unless the operator overrides explicitly
	code, b2 := call(authzTok, "POST", "/api/v1/execution-authorizations", map[string]any{"decision_id": dec.DecisionID, "run_id": "run-skil-2", "commands": []string{"sleep"}})
	if code != 201 {
		t.Fatalf("issue unpinned: %d %s", code, b2)
	}
	curAuthz = filepath.Join(tmp, "authz-2.json")
	_ = os.WriteFile(curAuthz, b2, 0o600)
	curCmd = []string{"sleep", "0"}
	if _, se, err := skrun(art, "run-skil-2", "attempt-skil-0000000005", "--package", pkg); err == nil || !strings.Contains(se, "pins no executable") {
		t.Fatalf("an unpinned executable was not refused: err=%v %s", err, se)
	}
	if sandbox {
		if so, se, err := skrun(art, "run-skil-2", "attempt-skil-0000000006", "--package", pkg, "--allow-unpinned-executables"); err != nil {
			t.Fatalf("the refusal burnt the authorization, or the override does not work: %v %s %s", err, so, se)
		}
	}
}

// withReviewApproval adds review_requires_approval to an assurance block.
func withReviewApproval(a map[string]any) map[string]any {
	a["review_requires_approval"] = true
	return a
}

func itoa(n int) string { return strconv.Itoa(n) }

// writeOtherTGZ writes a small, valid package that is NOT the evidenced one.
func writeOtherTGZ(t *testing.T, path string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "SKILL.md", Typeflag: tar.TypeReg, Mode: 0o644, Size: 8})
	_, _ = tw.Write([]byte("# other\n"))
	_ = tw.Close()
	_ = gz.Close()
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

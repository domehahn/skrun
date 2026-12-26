package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/domehahn/skrun/internal/artifact"
	"github.com/domehahn/skrun/internal/fsperm/fspermtest"
	"github.com/domehahn/skrun/internal/policy"
	"github.com/domehahn/skrun/internal/receipt"
)

// prodFixture is a valid production invocation up to the consume step: a signed execution authorization for an artifact directory, and a
// stand-in skgate that only counts consume calls (none may happen when a precondition refuses the run).
type prodFixture struct {
	dir, art, ws, authz, pub, key string
	consumes                      *atomic.Int32
	gateURL                       string
}

func newProdFixture(t *testing.T, mutate func(map[string]any)) prodFixture {
	t.Helper()
	return newProdFixtureWith(t, nil, mutate)
}

// newProdFixtureWith is newProdFixture with a hook that adds files to the artifact directory before it is digested.
func newProdFixtureWith(t *testing.T, prepare func(artifactDir string), mutate func(map[string]any)) prodFixture {
	t.Helper()
	dir := t.TempDir()
	f := prodFixture{dir: dir, art: filepath.Join(dir, "art"), ws: filepath.Join(dir, "ws"), consumes: &atomic.Int32{}}
	_ = os.MkdirAll(f.art, 0o755)
	_ = os.MkdirAll(f.ws, 0o755)
	_ = os.WriteFile(filepath.Join(f.art, "SKILL.md"), []byte("# s\n"), 0o644)
	if prepare != nil {
		prepare(f.art)
	}
	d, err := artifact.DigestDirectory(f.art)
	if err != nil {
		t.Fatal(err)
	}
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	p := map[string]any{"schema_version": policy.AuthorizationSchemaV1, "authorization_id": "auth-1", "decision_id": "dec-1", "audience": "skrun",
		"environment": "production", "artifact_digest": d, "policy_digest": "sha256:" + strings.Repeat("b", 64), "run_id": "run-1", "commands": []string{"echo"},
		"max_uses": 1, "issued_at": now.Add(-time.Minute).Format(time.RFC3339), "expires_at": now.Add(10 * time.Minute).Format(time.RFC3339),
		"issued_by": "skgate", "key_id": policy.KeyIDOf(gpub),
		"runtime_policy": map[string]any{"schema_version": "1.0.0", "artifact_digest": d, "allowed_commands": []string{"echo"}, "allowed_secrets": []string{},
			"allow_workspace_write": false, "allow_network": false, "timeout_seconds": 5, "max_output_bytes": 1024}}
	if mutate != nil {
		mutate(p)
	}
	raw, _ := json.Marshal(p)
	const typ = policy.AuthorizationPayloadType
	sig := ed25519.Sign(gpriv, []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(typ), typ, len(raw), raw)))
	env, _ := json.Marshal(map[string]any{"payloadType": typ, "payload": base64.StdEncoding.EncodeToString(raw),
		"signatures": []map[string]string{{"keyid": policy.KeyIDOf(gpub), "sig": base64.StdEncoding.EncodeToString(sig)}}})
	f.authz = filepath.Join(dir, "authz.json")
	_ = os.WriteFile(f.authz, env, 0o600)
	f.pub = filepath.Join(dir, "gate.pub")
	_ = os.WriteFile(f.pub, []byte(hex.EncodeToString(gpub)), 0o600)
	_, rpriv, _ := ed25519.GenerateKey(rand.Reader)
	f.key = filepath.Join(dir, "receipt.key")
	_ = os.WriteFile(f.key, []byte(hex.EncodeToString(rpriv)), 0o600)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/consume") {
			f.consumes.Add(1)
		}
		http.Error(w, "stand-in", http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)
	f.gateURL = srv.URL
	return f
}

func (f prodFixture) exec(extra ...string) error {
	args := []string{"--production", "--authorization", f.authz, "--run-id", "run-1", "--skgate-url", f.gateURL, "--skgate-key-file", f.pub,
		"--artifact-dir", f.art, "--workspace", f.ws, "--receipt", filepath.Join(f.dir, "receipt.json")}
	args = append(args, extra...)
	args = append(args, "--", "echo", "hi")
	return execCmd(args)
}

// WP4: every production precondition refuses BEFORE the authorization is consumed.
func TestProductionPreconditionsRefuseBeforeConsume(t *testing.T) {
	f := newProdFixture(t, nil)
	t.Setenv("SKRUN_SKGATE_TOKEN", "runner-token-for-the-stand-in")
	t.Setenv("SKRUN_SIGNING_KEY", "")
	os.Unsetenv("SKRUN_SIGNING_KEY")
	cases := []struct {
		name  string
		setup func()
		args  []string
		want  string
	}{
		{"no receipt key", nil, nil, "requires a receipt signing key"},
		{"key from env", func() { t.Setenv("SKRUN_SIGNING_KEY", strings.Repeat("ab", 64)) }, []string{"--sign-key-file", f.key}, "never comes from an environment variable"},
		{"key file readable by others", func() { os.Unsetenv("SKRUN_SIGNING_KEY"); fspermtest.ExposeToOthers(t, f.key) }, []string{"--sign-key-file", f.key}, "group/other access"},
		{"recheck 0", func() { fspermtest.MakeOwnerOnly(t, f.key) }, []string{"--sign-key-file", f.key, "--recheck-interval", "0"}, "--recheck-interval 0"},
		{"recheck 24h", nil, []string{"--sign-key-file", f.key, "--recheck-interval", "24h"}, "outside"},
		{"bad traceparent", nil, []string{"--sign-key-file", f.key, "--trace-parent", "00-zz"}, "traceparent"},
		{"gate requirement without decision", nil, []string{"--sign-key-file", f.key, "--require-production-gate"}, "need --decision"},
		{"vault flags without allowed secrets", nil, []string{"--sign-key-file", f.key, "--vault-url", "https://vault.example"}, "allows no secrets"},
		{"two receipt keys", nil, []string{"--sign-key-file", f.key, "--receipt-transit-addr", "https://bao.example"}, "exclusive"},
	}
	for _, c := range cases {
		if c.setup != nil {
			c.setup()
		}
		err := f.exec(c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, want %q", c.name, err, c.want)
		}
	}
	if n := f.consumes.Load(); n != 0 {
		t.Fatalf("the authorization was consumed %d times by refused runs", n)
	}
	// positive control: with a key and a sane interval the run gets as far as the consume (refused by the stand-in skgate)
	os.Unsetenv("SKRUN_SIGNING_KEY")
	if err := f.exec("--sign-key-file", f.key, "--recheck-interval", "30s", "--allow-unpinned-executables"); err == nil || !strings.Contains(err.Error(), "not consumed") {
		t.Fatalf("positive control: %v", err)
	}
	if f.consumes.Load() == 0 {
		t.Fatal("positive control never reached the consume")
	}
}

// Allowed secrets in production need skvault leases; the ambient SKRUN_SECRET_* variables are no substitute.
func TestProductionSecretsNeedSkvault(t *testing.T) {
	f := newProdFixture(t, func(p map[string]any) {
		p["runtime_policy"].(map[string]any)["allowed_secrets"] = []string{"API_TOKEN"}
	})
	t.Setenv("SKRUN_SECRET_API_TOKEN", "ambient")
	if err := f.exec("--sign-key-file", f.key); err == nil || !strings.Contains(err.Error(), "only from skvault leases") {
		t.Fatalf("ambient secret accepted in production: %v", err)
	}
	leases := filepath.Join(f.dir, "leases.json")
	_ = os.WriteFile(leases, []byte(`{"API_TOKEN":"skv_1","OTHER":"skv_2"}`), 0o600)
	tok := filepath.Join(f.dir, "vault.tok")
	_ = os.WriteFile(tok, []byte("runner"), 0o600)
	if err := f.exec("--sign-key-file", f.key, "--vault-url", "https://127.0.0.1:1", "--vault-token-file", tok, "--vault-leases-file", leases); err == nil || !strings.Contains(err.Error(), "does not allow") {
		t.Fatalf("a lease outside the policy was accepted: %v", err)
	}
	_ = os.WriteFile(leases, []byte(`{}`), 0o600)
	if err := f.exec("--sign-key-file", f.key, "--vault-url", "https://127.0.0.1:1", "--vault-token-file", tok, "--vault-leases-file", leases); err == nil || !strings.Contains(err.Error(), "no skvault lease") {
		t.Fatalf("a missing lease was accepted: %v", err)
	}
	if f.consumes.Load() != 0 {
		t.Fatal("consumed")
	}
}

func TestDevelopmentRunKeepsV1ReceiptAndEnvKey(t *testing.T) {
	dir := t.TempDir()
	art := filepath.Join(dir, "art")
	_ = os.MkdirAll(art, 0o755)
	_ = os.WriteFile(filepath.Join(art, "SKILL.md"), []byte("x"), 0o644)
	d, _ := artifact.DigestDirectory(art)
	pol := filepath.Join(dir, "policy.json")
	pb, _ := json.Marshal(map[string]any{"schema_version": "1.0.0", "artifact_digest": d, "allowed_commands": []string{"echo"}, "allowed_secrets": []string{}, "allow_workspace_write": false, "allow_network": false, "timeout_seconds": 5, "max_output_bytes": 1024})
	_ = os.WriteFile(pol, pb, 0o600)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	t.Setenv("SKRUN_SIGNING_KEY", hex.EncodeToString(priv))
	rcPath := filepath.Join(dir, "r.json")
	if err := execCmd([]string{"--policy", pol, "--artifact-dir", art, "--workspace", dir, "--receipt", rcPath, "--", "echo", "hi"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(rcPath)
	if receipt.IsEnvelope(b) {
		t.Fatal("a development run wrote a v2 envelope")
	}
	if err := receiptCmd([]string{"verify", "--receipt", rcPath, "--key", hex.EncodeToString(pub)}); err != nil {
		t.Fatalf("v1 verification (kept for one release): %v", err)
	}
}

// `skrun receipt verify` verifies v2 envelopes with a key or a key set, and refuses tampering, unknown keys and evaluation receipts in production mode.
func TestReceiptVerifyV2CLI(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tp, _ := receipt.NewTraceParent()
	now := time.Now().UTC()
	rc := receipt.Receipt{ExecutionID: "exec-0123456789abcdef", PolicyDigest: "sha256:" + strings.Repeat("a", 64), IsolationBackend: "linux-bubblewrap", StartedAt: now, FinishedAt: now, Result: "SUCCESS", Started: true}
	bind := receipt.V2Binding{PackageDigest: "sha256:" + strings.Repeat("1", 64), TreeDigest: "sha256:" + strings.Repeat("2", 64), DecisionID: "dec-1", AuthorizationID: "auth-1", Environment: "production", Tenant: "default", TraceParent: tp}
	p := filepath.Join(dir, "r.json")
	if _, err := writeV2Receipt(p, rc, bind, receipt.NewMemorySigner(priv)); err != nil {
		t.Fatal(err)
	}
	if err := receiptCmd([]string{"verify", "--receipt", p, "--key", hex.EncodeToString(pub)}); err != nil {
		t.Fatal(err)
	}
	ks := filepath.Join(dir, "keys.json")
	kb, _ := json.Marshal(map[string]any{"keys": []map[string]any{{"key_id": receipt.KeyIDOf(pub), "public_key_hex": hex.EncodeToString(pub), "revoked": true}}})
	_ = os.WriteFile(ks, kb, 0o600)
	if err := receiptCmd([]string{"verify", "--receipt", p, "--key-file", ks}); err == nil {
		t.Fatal("a receipt signed by a revoked key verified")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := receiptCmd([]string{"verify", "--receipt", p, "--key", hex.EncodeToString(other)}); err == nil {
		t.Fatal("verified under another key")
	}
	b, _ := os.ReadFile(p)
	var env map[string]any
	_ = json.Unmarshal(b, &env)
	payload, _ := base64.StdEncoding.DecodeString(env["payload"].(string))
	env["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(payload), `"tenant":"default"`, `"tenant":"evil"`, 1)))
	tb, _ := json.Marshal(env)
	_ = os.WriteFile(p, tb, 0o600)
	if err := receiptCmd([]string{"verify", "--receipt", p, "--key", hex.EncodeToString(pub)}); err == nil {
		t.Fatal("a tampered receipt verified")
	}
}

func TestLoadReceiptSignerFromTransitAndDev(t *testing.T) {
	os.Unsetenv("SKRUN_SIGNING_KEY")
	if s, err := loadReceiptSigner(receiptKeyFlags{}, false); err != nil || s != nil {
		t.Fatalf("development without a key: %v %v", s, err)
	}
	if _, err := loadReceiptSigner(receiptKeyFlags{transitKey: "k"}, true); err == nil {
		t.Fatal("transit flags without an address")
	}
	if _, err := loadReceiptSigner(receiptKeyFlags{transitAddr: "http://bao.example.com"}, true); err == nil {
		t.Fatal("plain http Transit to a remote host")
	}
}

func TestVerifyOptionalDecision(t *testing.T) {
	dir := t.TempDir()
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	ks := policy.SingleKey(gpub)
	dig := "sha256:" + strings.Repeat("a", 64)
	now := time.Now().UTC()
	authz := policy.AuthorizationPayloadV1{DecisionID: "dec-1", Environment: "production", ArtifactDigest: dig}
	write := func(typ string, mutate func(map[string]any)) string {
		p := map[string]any{"schema_version": policy.DecisionSchemaV1, "decision_id": "dec-1", "decision": "ALLOW", "environment": "production", "audience": "skrun",
			"artifact_digest": dig, "policy_name": "p", "policy_digest": "sha256:" + strings.Repeat("b", 64), "issued_at": now.Add(-time.Minute).Format(time.RFC3339),
			"expires_at": now.Add(time.Hour).Format(time.RFC3339), "issued_by": "skgate", "key_id": policy.KeyIDOf(gpub),
			"runtime_policy": map[string]any{"schema_version": "1.0.0", "artifact_digest": dig, "allowed_commands": []string{"echo"}, "allowed_secrets": []string{},
				"allow_workspace_write": false, "allow_network": false, "timeout_seconds": 5, "max_output_bytes": 1024}}
		if typ == policy.DecisionV11PayloadType {
			p["schema_version"], p["production"], p["gate_id"], p["key_custody"] = policy.DecisionSchemaV11, true, "gate-a", policy.KeyCustodyTransit
		}
		if mutate != nil {
			mutate(p)
		}
		raw, _ := json.Marshal(p)
		sig := ed25519.Sign(gpriv, []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(typ), typ, len(raw), raw)))
		env, _ := json.Marshal(map[string]any{"payloadType": typ, "payload": base64.StdEncoding.EncodeToString(raw),
			"signatures": []map[string]string{{"keyid": policy.KeyIDOf(gpub), "sig": base64.StdEncoding.EncodeToString(sig)}}})
		f := filepath.Join(dir, fmt.Sprintf("d-%d.json", time.Now().UnixNano()))
		_ = os.WriteFile(f, env, 0o600)
		return f
	}
	v1, v11 := write(policy.DecisionPayloadType, nil), write(policy.DecisionV11PayloadType, nil)
	if err := verifyOptionalDecision(decisionFlags{file: v1}, ks, authz, now); err != nil {
		t.Fatalf("v1 decision without requirements: %v", err)
	}
	if err := verifyOptionalDecision(decisionFlags{file: v1, requireProduction: true}, ks, authz, now); err == nil {
		t.Fatal("a v1-only decision satisfied --require-production-gate")
	}
	if err := verifyOptionalDecision(decisionFlags{file: v11, requireProduction: true, gateIDs: "gate-b, gate-a"}, ks, authz, now); err != nil {
		t.Fatalf("v1.1 production decision: %v", err)
	}
	if err := verifyOptionalDecision(decisionFlags{file: v11, gateIDs: "gate-b"}, ks, authz, now); err == nil {
		t.Fatal("a decision of another gate was accepted")
	}
	nonProd := write(policy.DecisionV11PayloadType, func(p map[string]any) { p["production"], p["key_custody"] = false, "file" })
	if err := verifyOptionalDecision(decisionFlags{file: nonProd, requireProduction: true}, ks, authz, now); err == nil {
		t.Fatal("a non-production gate's decision was accepted")
	}
	other := write(policy.DecisionV11PayloadType, func(p map[string]any) { p["decision_id"] = "dec-2" })
	if err := verifyOptionalDecision(decisionFlags{file: other}, ks, authz, now); err == nil {
		t.Fatal("a decision the authorization does not derive from was accepted")
	}
}

// --stdout-file/--stderr-file are checked BEFORE the authorization is consumed: no overwrite, no relative path, nothing the sandboxed command
// could prepare (inside the workspace or the artifact directory), not both streams in one file, not with --evaluation.
func TestOutputFilesRefusedBeforeConsume(t *testing.T) {
	f := newProdFixture(t, nil)
	t.Setenv("SKRUN_SKGATE_TOKEN", "runner-token-for-the-stand-in")
	os.Unsetenv("SKRUN_SIGNING_KEY")
	out := t.TempDir()
	existing := filepath.Join(out, "exists")
	_ = os.WriteFile(existing, []byte("old"), 0o600)
	dangling := filepath.Join(out, "dangling")
	if err := os.Symlink(filepath.Join(out, "nowhere"), dangling); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	missing := "no such file" // the operating system's words for a parent directory that does not exist
	if runtime.GOOS == "windows" {
		missing = "cannot find the file"
	}
	cases := []struct {
		name string
		args []string
		want string
	}{
		{"existing file", []string{"--stdout-file", existing}, "refusing an existing path"},
		{"dangling symlink", []string{"--stdout-file", dangling}, "refusing an existing path"},
		{"relative", []string{"--stdout-file", "out.txt"}, "absolute path"},
		{"inside the workspace", []string{"--stdout-file", filepath.Join(f.ws, "out")}, "inside"},
		{"inside the artifact dir", []string{"--stderr-file", filepath.Join(f.art, "err")}, "inside"},
		{"same file", []string{"--stdout-file", filepath.Join(out, "o"), "--stderr-file", filepath.Join(out, "o")}, "must differ"},
		{"missing parent", []string{"--stdout-file", filepath.Join(out, "no", "o")}, missing},
	}
	for _, c := range cases {
		err := f.exec(append([]string{"--sign-key-file", f.key}, c.args...)...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v, want %q", c.name, err, c.want)
		}
	}
	if b, _ := os.ReadFile(existing); string(b) != "old" {
		t.Fatal("an existing file was overwritten")
	}
	if err := execCmd([]string{"--evaluation", "--artifact-dir", f.art, "--stdout-file", filepath.Join(out, "e"), "--", "echo"}); err == nil || !strings.Contains(err.Error(), "not supported with --evaluation") {
		t.Errorf("evaluation: %v", err)
	}
	if n := f.consumes.Load(); n != 0 {
		t.Fatalf("refused output files consumed the authorization %d times", n)
	}
	// positive control: a fresh path outside workspace and artifact dir gets as far as the consume
	if err := f.exec("--sign-key-file", f.key, "--allow-unpinned-executables", "--stdout-file", filepath.Join(out, "fresh")); err == nil || !strings.Contains(err.Error(), "not consumed") {
		t.Fatalf("positive control: %v", err)
	}
	if f.consumes.Load() == 0 {
		t.Fatal("positive control never reached the consume")
	}
}

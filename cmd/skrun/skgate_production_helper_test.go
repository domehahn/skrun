package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// What `skgate serve --production` needs since skgate main 7d865885 (docs/PRODUCTION_INVARIANTS.md, docs/MIGRATION.md "WP3"), built the way
// skgate's own production tests build it (internal/testutil/production.go, internal/testutil/transitstub, internal/multiproc/harness_test.go).
// skgate's internal packages cannot be imported from this module, so the pieces are mirrored here:
//
//   - the policy sets assurance.require_evaluation, require_complete and require_tree_digest and carries the `evaluation` block that authorizes
//     the production evaluation below (pinned spec/suite, runner key, adp-harness driver digest, attested provider model);
//   - the request carries a Verified Evaluation (DSSE application/vnd.skeval.verified-evaluation.v1+json) signed by a key of purpose
//     evaluation-verifier in the trust registry, bound to the package digest and the signed tree digest of the evidence;
//   - the decision key and the evaluation-authorizer key live in a loopback OpenBao Transit stand-in (D8: --production refuses key files);
//   - --gate-id names the gate.
//
// The Verified Evaluation is a TEST VECTOR signed by a test evaluation-verifier key (skgate's and skil's documented test pattern), not the output
// of a real skeval run: a real production evaluation needs the ADP agent harness with an attested provider model, which this test cannot run.
// skgate verifies it exactly as it verifies a real one (signature, key purpose, strict payload, subject binding, production adapter rules).

// skgateGateID is the --gate-id of the e2e gates.
const skgateGateID = "skrun-e2e-gate"

// The provider configuration of productionEvaluation, authorized by productionEvaluationPolicy (ids and digests only, no key material;
// values as in skgate internal/testutil/production.go).
var (
	prodDriver    = "sha256:" + strings.Repeat("d", 64)
	prodRegistry  = strings.Repeat("e", 64)
	prodProject   = "11111111-2222-4333-8444-555555555555"
	prodAttestKey = "sha256:" + strings.Repeat("f", 64)
	prodRunnerKey = "sha256:" + strings.Repeat("5", 64)
	prodSpec      = "sha256:" + strings.Repeat("2", 64)
	prodSuite     = "sha256:" + strings.Repeat("3", 64)
)

// productionAssurance is a production policy's assurance block: every production invariant set.
func productionAssurance(minVersion string) map[string]any {
	return map[string]any{"provider": "skil", "minimum_version": minVersion, "maximum_age": "168h",
		"require_complete": true, "require_evaluation": true, "require_tree_digest": true, "require_sbom": true}
}

// productionSignatures and productionProvenance are the signatures and provenance blocks of a production policy (skgate main 7c1ec67c, #13): the
// artifact signature statement and the in-toto provenance of a builder key from the trust registry are verified, not only the evidence signature.
func productionSignatures() map[string]any {
	return map[string]any{"required": true, "trusted_identities": []string{}, "trust_bundle": true}
}

func productionProvenance() map[string]any { return map[string]any{"required": true} }

// builderKey is a test builder key (trust-registry purpose builder): it signs the in-toto provenance statement about the package digest.
type builderKey struct{ verifierKey }

func newBuilderKey(t *testing.T) builderKey { return builderKey{newVerifierKey(t)} }

func (k builderKey) trusted() map[string]any {
	m := k.verifierKey.trusted()
	m["purpose"] = "builder"
	return m
}

// provenance is the DSSE in-toto statement (SLSA provenance predicate) about exactly pkg, as skgate's testutil.Provenance signs it.
func (k builderKey) provenance(pkg string) map[string]any {
	st, _ := json.Marshal(map[string]any{"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://slsa.dev/provenance/v1",
		"subject":   []any{map[string]any{"name": "skill", "digest": map[string]any{"sha256": strings.TrimPrefix(pkg, "sha256:")}}},
		"predicate": map[string]any{"buildDefinition": map[string]any{"buildType": "skrun-e2e"}}})
	const typ = "application/vnd.in-toto+json"
	pae := append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(typ), typ, len(st))), st...)
	return map[string]any{"payloadType": typ, "payload": base64.StdEncoding.EncodeToString(st),
		"signatures": []map[string]string{{"keyid": k.id, "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, pae))}}}
}

// skillBOM is the skil.skill-bom/v1 member of the evidence for an artifact directory (flat: the e2e artifacts hold files only): the real file
// digests, sorted by path, bom_digest = sha256 of the canonical JSON with bom_digest "" (as skil's SkillBOMV1.ComputeDigest and skgate re-check it).
func skillBOM(t *testing.T, pkg, tree, artDir string) map[string]any {
	t.Helper()
	entries, err := os.ReadDir(artDir)
	if err != nil {
		t.Fatal(err)
	}
	files := []any{}
	for _, e := range entries { // ReadDir is sorted by name
		if e.IsDir() {
			t.Fatalf("skillBOM: nested directory %s in the e2e artifact", e.Name())
		}
		b, err := os.ReadFile(filepath.Join(artDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		files = append(files, map[string]any{"path": e.Name(), "sha256": hex.EncodeToString(sum[:])})
	}
	bom := map[string]any{"format": "skil.skill-bom/v1", "package_digest": pkg, "tree_digest": tree, "files": files, "dependencies": []any{}, "license": "MIT", "bom_digest": ""}
	canon, _ := json.Marshal(bom)
	sum := sha256.Sum256(canon)
	bom["bom_digest"] = "sha256:" + hex.EncodeToString(sum[:])
	return bom
}

// evidencePipeline returns the skil evidence-pipeline members of complete evidence (skgate re-derives `complete` from them; require_complete
// counts nothing else): every baseline check executed, the evaluation check bound to the Verified Evaluation's record digest.
func evidencePipeline(evalRecordDigest string) ([]any, map[string]any) {
	var checks []any
	for _, id := range []string{"static-scan", "dependency-analysis", "vulnerability-lookup", "malware-signatures", "capability-analysis", "assurance-closure", "evaluation", "package-signature", "provenance"} {
		c := map[string]any{"id": id, "required": true, "outcome": "executed"}
		if id == "evaluation" {
			c["result_digest"] = evalRecordDigest
		}
		checks = append(checks, c)
	}
	return checks, map[string]any{"profile": "skil.evidence-pipeline/v1", "policy_version": "skil.required-checks/v1"}
}

// productionEvaluationPolicy is the policy.evaluation block that productionEvaluation satisfies.
func productionEvaluationPolicy() map[string]any {
	return map[string]any{
		"environment":  "assurance-eval",
		"pinned_specs": []any{map[string]any{"spec_digest": prodSpec, "suite_digest": prodSuite}},
		"runner_keys":  []any{prodRunnerKey},
		"limits":       map[string]any{"timeout_seconds": 60, "max_memory_mb": 256, "max_pids": 64, "max_output_bytes": 1 << 20, "max_cpu_seconds": 60, "max_executions": 16},
		"executables":  []any{map[string]any{"name": "sh", "sha256": "sha256:" + strings.Repeat("0", 64)}},
		"provider_model": map[string]any{"enabled": true, "max_requests": 40, "max_input_tokens": 200000, "max_output_tokens": 30000,
			"attestation": map[string]any{"key_ids": []any{prodAttestKey}, "providers": []any{map[string]any{
				"provider": "scaleway", "host": "api.scaleway.ai", "project": prodProject, "model_refs": []any{"scaleway/mistral-small"}, "registry_digests": []any{prodRegistry}}}}},
		"adp_harness": map[string]any{"driver_digests": []any{prodDriver}},
	}
}

// productionEvaluation is a positive, complete Verified Evaluation that a production gate admits: the ADP agent harness with a provider model over
// the adp-harness-driver bridge, a pinned driver, attested model calls, an allowed runner key. pkg is the package (subject) digest, tree the signed
// tree digest of the evidence.
func productionEvaluation(pkg, tree, verifierKeyID string, now time.Time) map[string]any {
	d := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	return map[string]any{
		"schema_version": "skeval.verified-evaluation/v1",
		"subject":        map[string]any{"artifact_digest": tree, "package_digest": pkg, "tree_digest": tree},
		"record_digest":  d("1"), "spec_digest": prodSpec, "suite_digest": prodSuite,
		"authorization_id": "ea-skrun-e2e-1", "authorization_digest": d("4"), "task_id": "task-e2e", "run_id": "run-e2e",
		"runner_key_id": prodRunnerKey, "runner_identity": "skeval-runner", "runner_version": "0.1.0", "runner_digest": d("6"),
		"harness_digest": d("7"), "isolation_backend": "adp-harness:docker", "isolation_bridge": "adp-harness-driver",
		"policy_digest": d("8"), "verifier_policy_digest": d("9"), "model_mode": "provider", "harness_adapter": "adp-harness",
		"counts":              map[string]any{"required": 6, "executed": 6, "passed": 6, "failed": 0, "skipped": 0, "errors": 0},
		"coverage_sufficient": true, "executed_all_required": true, "passed": true,
		"observations_digest": d("a"), "results_digest": d("b"),
		"verified_at": now.UTC().Add(-time.Minute).Format(time.RFC3339), "expires_at": now.Add(2 * time.Hour).UTC().Format(time.RFC3339),
		"verifier_key_id": verifierKeyID,
		"driver_digest":   prodDriver,
		"model_binding": map[string]any{
			"kind": "adp-model-call", "provider": "scaleway", "host": "api.scaleway.ai", "project": prodProject, "model_ref": "scaleway/mistral-small",
			"model": "mistral-small-3.2-24b-instruct-2506", "registry_digest": prodRegistry, "calls": 6, "attestation_key_ids": []any{prodAttestKey},
			"attestations_digest": d("c"),
		},
	}
}

// verifierKey is a test evaluation-verifier key. Its id is the fingerprint (sha256 of the raw public key), as skeval signs and skil expects.
type verifierKey struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	id   string
}

func newVerifierKey(t *testing.T) verifierKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(pub)
	return verifierKey{priv: priv, pub: pub, id: "sha256:" + hex.EncodeToString(s[:])}
}

// trusted is the trust-registry entry (purpose evaluation-verifier: the only purpose that may sign a Verified Evaluation).
func (k verifierKey) trusted() map[string]any {
	der, _ := x509.MarshalPKIXPublicKey(k.pub)
	return map[string]any{"id": k.id, "purpose": "evaluation-verifier", "algorithm": "ed25519",
		"public_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
}

// sign returns the DSSE envelope of the Verified Evaluation as skeval's verifier signs it.
func (k verifierKey) sign(ve map[string]any) map[string]any {
	payload, _ := json.Marshal(ve)
	const typ = "application/vnd.skeval.verified-evaluation.v1+json"
	pae := append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(typ), typ, len(payload))), payload...)
	return map[string]any{"payloadType": typ, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"keyid": k.id, "sig": base64.StdEncoding.EncodeToString(ed25519.Sign(k.priv, pae))}}}
}

// transitStub is a loopback stand-in for the two OpenBao Transit calls skgate makes (key metadata, sign), as skgate's
// internal/testutil/transitstub. Test use only: it keeps Ed25519 keys in memory.
type transitStub struct {
	*httptest.Server
	Token string
	mu    sync.Mutex
	keys  map[string]ed25519.PrivateKey
	signs int
}

func newTransitStub(t *testing.T) *transitStub {
	t.Helper()
	tok := make([]byte, 16)
	_, _ = rand.Read(tok)
	s := &transitStub{Token: hex.EncodeToString(tok), keys: map[string]ed25519.PrivateKey{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	t.Cleanup(s.Close)
	return s
}

// addKey holds priv (or a fresh key when nil) under name and returns its public key.
func (s *transitStub) addKey(name string, priv ed25519.PrivateKey) ed25519.PublicKey {
	if priv == nil {
		_, priv, _ = ed25519.GenerateKey(rand.Reader)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[name] = priv
	return priv.Public().(ed25519.PublicKey)
}

func (s *transitStub) signCount() int { s.mu.Lock(); defer s.mu.Unlock(); return s.signs }

func (s *transitStub) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") != s.Token {
		http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")
	if len(parts) != 3 || parts[0] != "transit" {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	k, ok := s.keys[parts[2]]
	s.mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case parts[1] == "keys" && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": "ed25519", "latest_version": 1,
			"keys": map[string]any{"1": map[string]any{"public_key": base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey)), "name": "ed25519"}}}})
	case parts[1] == "sign" && r.Method == http.MethodPost:
		var in struct {
			Input      string `json:"input"`
			KeyVersion int    `json:"key_version"`
		}
		msg, err := []byte(nil), json.NewDecoder(r.Body).Decode(&in)
		if err == nil {
			msg, err = base64.StdEncoding.DecodeString(in.Input)
		}
		if err != nil || (in.KeyVersion != 0 && in.KeyVersion != 1) {
			http.Error(w, `{"errors":["bad request"]}`, http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.signs++
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(ed25519.Sign(k, msg))}})
	default:
		http.Error(w, `{"errors":["unsupported"]}`, http.StatusMethodNotAllowed)
	}
}

// productionGate returns the `skgate serve --production` key arguments and environment: the decision key from keyFile (written by `skgate
// keygen`, whose .pub skrun pins) and a fresh evaluation-authorizer key, both held by a loopback Transit stub, and --gate-id.
func productionGate(t *testing.T, keyFile string) (*transitStub, []string, []string) {
	t.Helper()
	kb, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(kb)))
	if err != nil {
		t.Fatal(err)
	}
	var priv ed25519.PrivateKey
	switch len(raw) {
	case ed25519.SeedSize:
		priv = ed25519.NewKeyFromSeed(raw)
	case ed25519.PrivateKeySize:
		priv = ed25519.PrivateKey(raw)
	default:
		t.Fatalf("decision key %s: %d bytes", filepath.Base(keyFile), len(raw))
	}
	st := newTransitStub(t)
	st.addKey("skgate-decision", priv)
	st.addKey("skgate-evaluation-authorizer", nil)
	args := []string{"--gate-id", skgateGateID, "--decision-key-transit", st.URL, "--evaluation-authorizer-key-transit-key", "skgate-evaluation-authorizer"}
	return st, args, []string{"SKGATE_TRANSIT_TOKEN=" + st.Token}
}

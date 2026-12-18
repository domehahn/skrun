package receipt

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dlclark/regexp2"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The skillspec schema (testdata/skillspec, copied from skillspec 6713047 schemas/skrun-receipt-v2.schema.json) uses ECMA-262 lookaheads
// (trace_parent), so it is compiled with an ECMA regexp engine.
type ecmaRegexp regexp2.Regexp

func (re *ecmaRegexp) MatchString(s string) bool {
	ok, err := (*regexp2.Regexp)(re).MatchString(s)
	return err == nil && ok
}
func (re *ecmaRegexp) String() string { return (*regexp2.Regexp)(re).String() }

func compileSchema(t *testing.T, file string) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.UseRegexpEngine(func(s string) (jsonschema.Regexp, error) {
		re, err := regexp2.Compile(s, regexp2.ECMAScript)
		if err != nil {
			return nil, err
		}
		return (*ecmaRegexp)(re), nil
	})
	c.AssertFormat()
	sch, err := c.Compile("testdata/skillspec/" + file)
	if err != nil {
		t.Fatal(err)
	}
	return sch
}

func validateJSON(t *testing.T, sch *jsonschema.Schema, b []byte) error {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	return sch.Validate(v)
}

func sampleV2(t *testing.T) ReceiptV2 {
	t.Helper()
	tp, err := NewTraceParent()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC().Add(-2 * time.Second)
	rc := Receipt{ExecutionID: "0123456789abcdef01234567", PolicyDigest: "sha256:" + strings.Repeat("a", 64), IsolationBackend: "linux-bubblewrap",
		StartedAt: start, FinishedAt: start.Add(1500 * time.Millisecond), Result: "SUCCESS", ExitCode: 0, Started: true,
		StdoutDigest: "sha256:" + strings.Repeat("b", 64), StderrDigest: "sha256:" + strings.Repeat("c", 64), Stdout: "raw output must not survive",
		ResourceUsage: &ResourceUsage{DurationMS: 1500, StdoutBytes: 27}, DeniedActions: []DeniedAction{{Type: "network", Value: "all", Reason: "network access is disabled by policy"}},
		WorkloadIdentity: &WorkloadIdentity{Platform: "linux/amd64", IsolationBackend: "linux-bubblewrap"}}
	return ToV2(rc, V2Binding{PackageDigest: "sha256:" + strings.Repeat("1", 64), TreeDigest: "sha256:" + strings.Repeat("2", 64), DecisionID: "dec-1",
		AuthorizationID: "auth-1", RunID: "run-1", AttemptID: "attempt-0123456789abcdef", Environment: "production", Tenant: "default", TraceParent: tp, BinaryVersion: "skrun test"})
}

func newSigner(t *testing.T) (Signer, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return NewMemorySigner(priv), pub
}

func trusted(pub ed25519.PublicKey) []VerifyKey {
	return []VerifyKey{{KeyID: KeyIDOf(pub), Public: pub}}
}

func TestReceiptV2SignVerifyAndSchema(t *testing.T) {
	payloadSchema, envSchema := compileSchema(t, "skrun-receipt-v2.schema.json"), compileSchema(t, "dsse-envelope.schema.json")
	s, pub := newSigner(t)
	env, payload, err := SignV2(sampleV2(t), s)
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(env)
	if err := validateJSON(t, envSchema, doc); err != nil {
		t.Fatalf("envelope does not validate against the skillspec DSSE schema: %v", err)
	}
	if err := validateJSON(t, payloadSchema, payload); err != nil {
		t.Fatalf("payload does not validate against the skillspec receipt v2 schema: %v\n%s", err, payload)
	}
	// the schema check is real: an extra member or a missing tenant fails it
	if validateJSON(t, payloadSchema, []byte(strings.Replace(string(payload), `{"schema_version"`, `{"stdout":"x","schema_version"`, 1))) == nil ||
		validateJSON(t, payloadSchema, []byte(strings.Replace(string(payload), `"tenant":"default",`, ``, 1))) == nil {
		t.Fatal("the schema accepted an invalid payload")
	}
	if strings.Contains(string(payload), "raw output") {
		t.Fatal("raw output leaked into the v2 payload")
	}
	got, err := VerifyV2(doc, trusted(pub))
	if err != nil || got.KeyID != KeyIDOf(pub) || got.Result != ResultSuccess || got.Environment != "production" || got.Tenant != "default" {
		t.Fatalf("%+v %v", got, err)
	}
	if env.PayloadType != PayloadTypeV2 || env.Signatures[0].KeyID != got.KeyID {
		t.Fatal("envelope type/keyid")
	}
}

// Every result shape the runtime can produce is schema-valid (the schema's allOf relations).
func TestReceiptV2ResultShapesValidateAgainstSchema(t *testing.T) {
	sch := compileSchema(t, "skrun-receipt-v2.schema.json")
	s, _ := newSigner(t)
	base := sampleV2(t)
	mk := func(rc Receipt) ReceiptV2 {
		r := ToV2(rc, V2Binding{PackageDigest: base.PackageDigest, TreeDigest: base.TreeDigest, DecisionID: "d", AuthorizationID: "a", Environment: "staging", Tenant: "acme", TraceParent: base.TraceParent})
		return r
	}
	now := time.Now()
	cases := map[string]Receipt{
		"failed":    {ExecutionID: "exec-0000000000000001", PolicyDigest: base.PolicyDigest, StartedAt: now, FinishedAt: now, Result: "FAILED", ExitCode: 3, Started: true, IsolationBackend: "process-dev"},
		"timed out": {ExecutionID: "exec-0000000000000002", PolicyDigest: base.PolicyDigest, StartedAt: now, FinishedAt: now, Result: "FAILED", ExitCode: 124, TimedOut: true, Started: true, IsolationBackend: "b"},
		"aborted":   {ExecutionID: "exec-0000000000000003", PolicyDigest: base.PolicyDigest, StartedAt: now, FinishedAt: now, Result: "FAILED", ExitCode: -1, Started: true, Aborted: "run aborted: revoked", AbortReason: AbortRevoked, AbortedAt: now, IsolationBackend: "b"},
		"denied":    {ExecutionID: "exec-0000000000000004", PolicyDigest: base.PolicyDigest, StartedAt: now, FinishedAt: now, Result: "FAILED", ExitCode: -1, DeniedActions: []DeniedAction{{Type: "command", Value: strings.Repeat("x", 3000), Reason: "no"}}},
		"signal":    {ExecutionID: "exec-0000000000000005", PolicyDigest: base.PolicyDigest, StartedAt: now, FinishedAt: now, Result: "FAILED", ExitCode: 300, Started: true, Aborted: "x", IsolationBackend: "b"},
	}
	want := map[string]string{"failed": ResultFailed, "timed out": ResultTimedOut, "aborted": ResultAborted, "denied": ResultDenied, "signal": ResultAborted}
	for name, rc := range cases {
		r := mk(rc)
		if r.Result != want[name] {
			t.Errorf("%s: result %s", name, r.Result)
		}
		_, payload, err := SignV2(r, s)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := validateJSON(t, sch, payload); err != nil {
			t.Errorf("%s: schema: %v\n%s", name, err, payload)
		}
	}
}

// The skillspec example envelope (signed by skillspec's published example key) verifies with this implementation: same DSSE/PAE construction.
func TestReceiptV2VerifiesTheSkillspecExample(t *testing.T) {
	doc, err := os.ReadFile("testdata/skillspec/skrun-receipt-v2.dsse.json")
	if err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte("skillspec example receipt key - NOT A SECRET, NEVER TRUST"))
	pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	r, err := VerifyV2(doc, []VerifyKey{{KeyID: "skrun-receipt-example-2026", Public: pub}})
	if err != nil || r.Result != ResultAborted || r.AbortReason != AbortRevoked {
		t.Fatalf("%+v %v", r, err)
	}
	sch := compileSchema(t, "skrun-receipt-v2.schema.json")
	example, _ := os.ReadFile("testdata/skillspec/skrun-receipt-v2.json")
	if err := validateJSON(t, sch, example); err != nil {
		t.Fatal(err)
	}
}

func TestReceiptV2VerifyRefusals(t *testing.T) {
	s, pub := newSigner(t)
	other, otherPub := newSigner(t)
	env, _, err := SignV2(sampleV2(t), s)
	if err != nil {
		t.Fatal(err)
	}
	mutate := func(f func(*Envelope)) []byte {
		e := env
		e.Signatures = append([]EnvelopeSig(nil), env.Signatures...)
		f(&e)
		b, _ := json.Marshal(e)
		return b
	}
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	resign := func(p []byte, sg Signer, keyid string) []byte {
		sig, _ := sg.SignMessage(paeV2(p))
		b, _ := json.Marshal(Envelope{PayloadType: PayloadTypeV2, Payload: base64.StdEncoding.EncodeToString(p), Signatures: []EnvelopeSig{{KeyID: keyid, Sig: base64.StdEncoding.EncodeToString(sig)}}})
		return b
	}
	good, _ := json.Marshal(env)
	cases := map[string][]byte{
		"wrong payloadType": mutate(func(e *Envelope) { e.PayloadType = "application/vnd.skrun.receipt.v1+json" }),
		"no signature":      mutate(func(e *Envelope) { e.Signatures = nil }),
		"two signatures":    mutate(func(e *Envelope) { e.Signatures = append(e.Signatures, e.Signatures[0]) }),
		"unknown keyid":     mutate(func(e *Envelope) { e.Signatures[0].KeyID = "sha256:" + strings.Repeat("0", 64) }),
		"tampered payload": mutate(func(e *Envelope) {
			e.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(payload), "SUCCESS", "FAILED!", 1)))
		}),
		"signed by other key": resign(payload, other, KeyIDOf(pub)),
		"key_id != keyid":     resign([]byte(strings.Replace(string(payload), KeyIDOf(pub), KeyIDOf(otherPub), 1)), s, KeyIDOf(pub)),
		"unknown member":      resign([]byte(strings.Replace(string(payload), `{"schema_version"`, `{"stdout":"x","schema_version"`, 1)), s, KeyIDOf(pub)),
		"duplicate member":    resign([]byte(strings.Replace(string(payload), `{"schema_version":"skrun.receipt/v2"`, `{"schema_version":"skrun.receipt/v2","schema_version":"skrun.receipt/v2"`, 1)), s, KeyIDOf(pub)),
		"v1 schema_version":   resign([]byte(strings.Replace(string(payload), "skrun.receipt/v2", "1.0.0", 1)), s, KeyIDOf(pub)),
		"v1 receipt":          []byte(`{"schema_version":"1.0.0","signature":"00","signature_algorithm":"ed25519"}`),
	}
	for name, doc := range cases {
		if _, err := VerifyV2(doc, trusted(pub)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := VerifyV2(good, trusted(pub)); err != nil {
		t.Fatal(err)
	}
	// a revoked key, and a key outside its window at finished_at
	if _, err := VerifyV2(good, []VerifyKey{{KeyID: KeyIDOf(pub), Public: pub, Revoked: true}}); err == nil {
		t.Error("revoked key accepted")
	}
	if _, err := VerifyV2(good, []VerifyKey{{KeyID: KeyIDOf(pub), Public: pub, NotBefore: time.Now().Add(time.Hour)}}); err == nil {
		t.Error("not-yet-valid key accepted")
	}
}

func TestReceiptV2SignRefusesInvalidReceipts(t *testing.T) {
	s, _ := newSigner(t)
	for name, f := range map[string]func(*ReceiptV2){
		"no tenant":          func(r *ReceiptV2) { r.Tenant = "" },
		"bad environment":    func(r *ReceiptV2) { r.Environment = "Prod Env" },
		"no package digest":  func(r *ReceiptV2) { r.PackageDigest = "" },
		"uppercase digest":   func(r *ReceiptV2) { r.TreeDigest = "sha256:" + strings.Repeat("A", 64) },
		"zero trace":         func(r *ReceiptV2) { r.TraceParent = "00-" + strings.Repeat("0", 32) + "-00f067aa0ba902b7-01" },
		"no authorization":   func(r *ReceiptV2) { r.AuthorizationID = "" },
		"aborted w/o time":   func(r *ReceiptV2) { r.Result = ResultAborted; r.AbortReason = AbortRevoked },
		"success exit 1":     func(r *ReceiptV2) { r.ExitCode = 1 },
		"free-text reason":   func(r *ReceiptV2) { r.Result, r.AbortedAt, r.AbortReason = ResultAborted, r.FinishedAt, "because" },
		"timed_out mismatch": func(r *ReceiptV2) { r.TimedOut = true },
	} {
		r := sampleV2(t)
		f(&r)
		if _, _, err := SignV2(r, s); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
	if _, _, err := SignV2(sampleV2(t), nil); err == nil {
		t.Error("signed without a key")
	}
}

func TestTraceParent(t *testing.T) {
	tp, _ := NewTraceParent()
	if !ValidTraceParent(tp) || !ValidTraceParent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01") {
		t.Fatal("valid traceparent refused")
	}
	for _, bad := range []string{"", "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"} {
		if ValidTraceParent(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

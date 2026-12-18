package policy

import (
	"encoding/json"
	"strings"
	"testing"
)

func signV11(t *testing.T, s signer, mutate func(map[string]any)) []byte {
	t.Helper()
	p := goodPayload(s)
	p["schema_version"], p["production"], p["gate_id"], p["key_custody"] = DecisionSchemaV11, true, "gate-prod-eu1", KeyCustodyTransit
	if mutate != nil {
		mutate(p)
	}
	raw, _ := json.Marshal(p)
	return envelope(s, raw, DecisionV11PayloadType)
}

func TestVerifyDecisionV11(t *testing.T) {
	s := newSigner(t)
	ks := SingleKey(s.pub)
	prod := GateRequirements{RequireProduction: true, GateIDs: []string{"gate-prod-eu1"}}
	env := signV11(t, s, nil)
	p, err := VerifyDecisionV11(env, ks, "production", dig, now, prod)
	if err != nil || !p.Production || p.GateID != "gate-prod-eu1" || p.DecisionID != "dec-1" {
		t.Fatalf("%+v %v", p, err)
	}
	// the evaluate response form, next to the v1 envelope
	var e map[string]any
	_ = json.Unmarshal(env, &e)
	var v1 map[string]any
	_ = json.Unmarshal(sign(t, s, nil), &v1)
	resp, _ := json.Marshal(map[string]any{"decision": "ALLOW", "signed_decision": v1, "signed_decision_v1_1": e})
	if !HasDecisionV11(resp) || HasDecisionV11(sign(t, s, nil)) {
		t.Fatal("HasDecisionV11")
	}
	if _, err := VerifyDecisionV11(resp, ks, "production", dig, now, prod); err != nil {
		t.Fatal(err)
	}
	// without requirements a non-production gate is accepted (v1 compatibility of intent)
	nonProd := signV11(t, s, func(p map[string]any) {
		p["production"], p["key_custody"], p["gate_id"] = false, "file", "unnamed-nonproduction-gate"
	})
	if _, err := VerifyDecisionV11(nonProd, ks, "production", dig, now, GateRequirements{}); err != nil {
		t.Fatal(err)
	}
	other := newSigner(t)
	for name, doc := range map[string][]byte{
		"non-production gate":   nonProd,
		"file custody":          signV11(t, s, func(p map[string]any) { p["key_custody"] = "file" }),
		"other gate":            signV11(t, s, func(p map[string]any) { p["gate_id"] = "gate-staging" }),
		"no gate id":            signV11(t, s, func(p map[string]any) { p["gate_id"] = "" }),
		"v1 schema in v1.1":     signV11(t, s, func(p map[string]any) { p["schema_version"] = DecisionSchemaV1 }),
		"unknown member":        signV11(t, s, func(p map[string]any) { p["extra"] = 1 }),
		"wrong key id":          signV11(t, s, func(p map[string]any) { p["key_id"] = KeyIDOf(other.pub) }),
		"other environment":     signV11(t, s, func(p map[string]any) { p["environment"] = "staging" }),
		"other artifact":        signV11(t, s, func(p map[string]any) { p["artifact_digest"] = "sha256:" + strings.Repeat("c", 64) }),
		"DENY":                  signV11(t, s, func(p map[string]any) { p["decision"] = "DENY" }),
		"signed by another key": signV11(t, other, nil),
		"a v1 envelope":         sign(t, s, nil),
		"v1.1 bytes, v1 type":   envelope(s, []byte(`{}`), DecisionPayloadType),
	} {
		if _, err := VerifyDecisionV11(doc, ks, "production", dig, now, prod); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDecisionV1AcceptsATenant(t *testing.T) {
	s := newSigner(t)
	p, err := VerifyDecisionV1(sign(t, s, func(p map[string]any) { p["tenant"] = "acme" }), SingleKey(s.pub), "production", dig, now)
	if err != nil || p.Tenant != "acme" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestBindDecisionToAuthorization(t *testing.T) {
	d := DecisionPayloadV1{DecisionID: "dec-1", Environment: "production", Tenant: "acme", ArtifactDigest: dig, PackageDigest: "sha256:" + strings.Repeat("e", 64)}
	a := AuthorizationPayloadV1{DecisionID: "dec-1", Environment: "production", Tenant: "acme", ArtifactDigest: dig, PackageDigest: d.PackageDigest}
	if err := BindDecisionToAuthorization(d, a); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*AuthorizationPayloadV1){
		"decision": func(a *AuthorizationPayloadV1) { a.DecisionID = "dec-2" },
		"tenant":   func(a *AuthorizationPayloadV1) { a.Tenant = "other" },
		"package":  func(a *AuthorizationPayloadV1) { a.PackageDigest = "" },
		"artifact": func(a *AuthorizationPayloadV1) { a.ArtifactDigest = "sha256:" + strings.Repeat("f", 64) },
	} {
		b := a
		f(&b)
		if err := BindDecisionToAuthorization(d, b); err == nil {
			t.Errorf("%s mismatch accepted", name)
		}
	}
}

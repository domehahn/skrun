package policy

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func goodAuthz(s signer) map[string]any {
	return map[string]any{
		"schema_version": AuthorizationSchemaV1, "authorization_id": "auth-1", "decision_id": "dec-1", "audience": "skrun", "environment": "production",
		"artifact_digest": dig, "policy_digest": "sha256:" + strings.Repeat("b", 64), "run_id": "run-1", "task_id": "task-1",
		"commands": []string{"echo"}, "max_uses": 1,
		"issued_at": now.Add(-time.Minute).Format(time.RFC3339), "expires_at": now.Add(4 * time.Minute).Format(time.RFC3339),
		"issued_by": "skgate", "key_id": KeyIDOf(s.pub),
		"runtime_policy": map[string]any{"schema_version": "1.0.0", "artifact_digest": dig, "allowed_commands": []string{"echo"}, "allowed_secrets": []string{},
			"allow_workspace_write": false, "allow_network": false, "timeout_seconds": 5, "max_output_bytes": 1024},
	}
}

func signAuthz(s signer, mutate func(map[string]any)) []byte {
	p := goodAuthz(s)
	if mutate != nil {
		mutate(p)
	}
	raw, _ := json.Marshal(p)
	return envelope(s, raw, AuthorizationPayloadType)
}

func TestVerifyAuthorizationAccepts(t *testing.T) {
	s := newSigner(t)
	a, err := VerifyAuthorizationV1(signAuthz(s, nil), SingleKey(s.pub), "production", dig, "run-1", now)
	if err != nil || a.AuthorizationID != "auth-1" || a.RunID != "run-1" || !a.Policy.AllowsCommand("echo") || a.MaxUses != 1 {
		t.Fatalf("%v %+v", err, a)
	}
	// the issue-response form
	var env map[string]any
	_ = json.Unmarshal(signAuthz(s, nil), &env)
	wrapped, _ := json.Marshal(map[string]any{"authorization_id": "auth-1", "signed_authorization": env})
	if _, err := VerifyAuthorizationV1(wrapped, SingleKey(s.pub), "production", dig, "run-1", now); err != nil {
		t.Fatalf("wrapped form: %v", err)
	}
}

// An admission decision is validly signed by the same key and bound to the same digest, and still authorizes nothing.
func TestAnAdmissionDecisionIsNeverAnExecutionAuthorization(t *testing.T) {
	s := newSigner(t)
	_, err := VerifyAuthorizationV1(sign(t, s, nil), SingleKey(s.pub), "production", dig, "run-1", now)
	if err == nil || !strings.Contains(err.Error(), "admission decision") {
		t.Fatalf("an admission decision must be refused with an explanation: %v", err)
	}
	// and an authorization is not a decision
	if _, err := VerifyDecisionV1(signAuthz(s, nil), SingleKey(s.pub), "production", dig, now); err == nil {
		t.Fatal("an execution authorization verified as an admission decision")
	}
	// re-labelling the type does not help: the signature covers the type
	var env map[string]any
	_ = json.Unmarshal(sign(t, s, nil), &env)
	env["payloadType"] = AuthorizationPayloadType
	b, _ := json.Marshal(env)
	if _, err := VerifyAuthorizationV1(b, SingleKey(s.pub), "production", dig, "run-1", now); err == nil {
		t.Fatal("a decision relabelled as an authorization verified")
	}
}

func TestVerifyAuthorizationFailsClosed(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	good := signAuthz(s, nil)
	raw, _ := json.Marshal(goodAuthz(s))
	tampered := func() []byte {
		e := map[string]any{}
		_ = json.Unmarshal(good, &e)
		e["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), `"run-1"`, `"run-2"`, 1)))
		b, _ := json.Marshal(e)
		return b
	}()
	dup := strings.Replace(string(raw), `"max_uses":1`, `"max_uses":9,"max_uses":1`, 1)
	unknown := strings.Replace(string(raw), `"audience"`, `"extra":1,"audience"`, 1)
	type c struct {
		data []byte
		ks   KeySet
		env  string
		dig  string
		run  string
	}
	ok := SingleKey(s.pub)
	base := func(data []byte) c { return c{data, ok, "production", dig, "run-1"} }
	with := func(mut func(map[string]any)) c { return base(signAuthz(s, mut)) }
	cases := map[string]c{
		"no key set":           {good, KeySet{}, "production", dig, "run-1"},
		"wrong key":            {good, SingleKey(other.pub), "production", dig, "run-1"},
		"tampered payload":     base(tampered),
		"another environment":  {good, ok, "staging", dig, "run-1"},
		"another artifact":     {good, ok, "production", "sha256:" + strings.Repeat("c", 64), "run-1"},
		"another run":          {good, ok, "production", dig, "run-2"},
		"no run id":            {good, ok, "production", dig, ""},
		"expired":              with(func(p map[string]any) { p["expires_at"] = now.Add(-time.Second).Format(time.RFC3339) }),
		"issued in the future": with(func(p map[string]any) { p["issued_at"] = now.Add(time.Hour).Format(time.RFC3339) }),
		"a week":               with(func(p map[string]any) { p["expires_at"] = now.Add(7 * 24 * time.Hour).Format(time.RFC3339) }),
		"two hours":            with(func(p map[string]any) { p["expires_at"] = now.Add(2 * time.Hour).Format(time.RFC3339) }),
		"wrong audience":       with(func(p map[string]any) { p["audience"] = "other" }),
		"wrong schema":         with(func(p map[string]any) { p["schema_version"] = "skgate.execution-authorization/v2" }),
		"no authorization id":  with(func(p map[string]any) { p["authorization_id"] = "" }),
		"no decision id":       with(func(p map[string]any) { p["decision_id"] = "" }),
		"zero uses":            with(func(p map[string]any) { p["max_uses"] = 0 }),
		"eleven uses":          with(func(p map[string]any) { p["max_uses"] = 11 }),
		"no commands": with(func(p map[string]any) {
			p["commands"] = []string{}
			p["runtime_policy"].(map[string]any)["allowed_commands"] = []string{}
		}),
		"commands differ from policy": with(func(p map[string]any) {
			p["runtime_policy"].(map[string]any)["allowed_commands"] = []string{"echo", "sh"}
		}),
		"policy artifact differs": with(func(p map[string]any) {
			p["runtime_policy"].(map[string]any)["artifact_digest"] = "sha256:" + strings.Repeat("d", 64)
		}),
		"key id of another key": with(func(p map[string]any) { p["key_id"] = KeyIDOf(other.pub) }),
		"invalid runtime":       with(func(p map[string]any) { p["runtime_policy"].(map[string]any)["timeout_seconds"] = 0 }),
		"wrong payload type":    base(envelope(s, raw, "application/json")),
		"decision type":         base(envelope(s, raw, DecisionPayloadType)),
		"duplicate member":      base(envelope(s, []byte(dup), AuthorizationPayloadType)),
		"unknown member":        base(envelope(s, []byte(unknown), AuthorizationPayloadType)),
		"not json":              base([]byte("{")),
		"unsigned text":         base([]byte(`{"authorization_id":"x","run_id":"run-1"}`)),
	}
	for name, x := range cases {
		if _, err := VerifyAuthorizationV1(x.data, x.ks, x.env, x.dig, x.run, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := VerifyAuthorizationV1(good, ok, "production", dig, "run-1", now); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func keySetJSON(t *testing.T, keys ...map[string]any) []byte {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"keys": keys})
	return b
}

func keyEntry(s signer, nb, na string, revoked bool) map[string]any {
	m := map[string]any{"key_id": KeyIDOf(s.pub), "public_key_hex": hexOf(s.pub)}
	if nb != "" {
		m["not_before"] = nb
	}
	if na != "" {
		m["not_after"] = na
	}
	if revoked {
		m["revoked"] = true
	}
	return m
}

func hexOf(b []byte) string {
	const d = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, x := range b {
		out = append(out, d[x>>4], d[x&15])
	}
	return string(out)
}

// Key rotation: the verifier accepts a set of keys with validity windows; a revoked or out-of-window key verifies nothing.
func TestKeyRotationAndRevocation(t *testing.T) {
	oldK, newK := newSigner(t), newSigner(t)
	cutover := now.Add(-time.Hour).Format(time.RFC3339)
	ks, err := ParseKeySet(keySetJSON(t, keyEntry(oldK, "", cutover, false), keyEntry(newK, cutover, "", false)))
	if err != nil {
		t.Fatal(err)
	}
	verify := func(s signer, at time.Time, mut func(map[string]any)) error {
		_, err := VerifyAuthorizationV1(signAuthz(s, mut), ks, "production", dig, "run-1", at)
		return err
	}
	if err := verify(newK, now, nil); err != nil {
		t.Fatalf("the new key: %v", err)
	}
	// the old key is past its window now
	if err := verify(oldK, now, nil); err == nil || !strings.Contains(err.Error(), "validity window") {
		t.Fatalf("the retired key must be refused: %v", err)
	}
	// the new key's window starts at the cut-over: an authorization issued before it is refused
	late, _ := ParseKeySet(keySetJSON(t, keyEntry(newK, now.Add(-30*time.Second).Format(time.RFC3339), "", false)))
	if _, err := VerifyAuthorizationV1(signAuthz(newK, nil), late, "production", dig, "run-1", now); err == nil || !strings.Contains(err.Error(), "not valid when the authorization was issued") {
		t.Fatalf("an authorization issued (now-1m) before the key's not_before (now-30s) was accepted: %v", err)
	}
	// revocation beats the window
	rev, _ := ParseKeySet(keySetJSON(t, keyEntry(newK, "", "", true)))
	if _, err := VerifyAuthorizationV1(signAuthz(newK, nil), rev, "production", dig, "run-1", now); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("revoked key: %v", err)
	}
	// a key that is not in the set is not trusted just because it signed correctly
	if err := verify(newSigner(t), now, nil); err == nil {
		t.Fatal("a key outside the set verified")
	}
}

func TestKeySetParsingIsStrict(t *testing.T) {
	s := newSigner(t)
	wrongID := keyEntry(s, "", "", false)
	wrongID["key_id"] = "sha256:" + strings.Repeat("0", 64)
	badTime := keyEntry(s, "yesterday", "", false)
	inverted := keyEntry(s, now.Format(time.RFC3339), now.Add(-time.Hour).Format(time.RFC3339), false)
	short := map[string]any{"key_id": "x", "public_key_hex": "abcd"}
	for name, doc := range map[string][]byte{
		"empty set":       []byte(`{"keys":[]}`),
		"key id mismatch": keySetJSON(t, wrongID),
		"bad time":        keySetJSON(t, badTime),
		"inverted window": keySetJSON(t, inverted),
		"short key":       keySetJSON(t, short),
		"duplicate":       keySetJSON(t, keyEntry(s, "", "", false), keyEntry(s, "", "", false)),
		"unknown member":  []byte(`{"keys":[],"trust_everyone":true}`),
		"not hex":         []byte("not a key"),
		"empty":           []byte(""),
	} {
		if _, err := ParseKeySet(doc); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if ks, err := ParseKeySet([]byte(hexOf(s.pub) + "\n")); err != nil || ks.Empty() {
		t.Fatalf("legacy single hex key: %v", err)
	}
	_ = ed25519.PublicKeySize
}

// E07: an Evaluation Authorization is never usable as a productive execution authorization, whoever signed it and however it is wrapped, and
// an assurance-* environment never runs a productive execution.
func TestAnEvaluationAuthorizationIsNeverAnExecutionAuthorization(t *testing.T) {
	s := newSigner(t)
	ks := SingleKey(s.pub) // even when the evaluation authorizer's key were (wrongly) in the production key set
	ea := map[string]any{"schema_version": "skeval.evaluation-authorization/v1", "authorization_id": "ea-1", "purpose": "evaluation",
		"environment": "assurance-eval", "audience": "skrun-evaluation", "artifact_digest": dig, "run_id": "run-1", "task_id": "task-1",
		"issued_at": now.Add(-time.Minute).Format(time.RFC3339), "expires_at": now.Add(4 * time.Minute).Format(time.RFC3339),
		"grants": map[string]any{"execution": false, "admission": false, "promotion": false}, "issued_by": "skgate", "key_id": KeyIDOf(s.pub)}
	raw, _ := json.Marshal(ea)
	bare := envelope(s, raw, evaluationAuthorizationPayloadType)
	for _, env := range []string{"production", "assurance-eval"} {
		if _, err := VerifyAuthorizationV1(bare, ks, env, dig, "run-1", now); err == nil {
			t.Fatalf("%s: an Evaluation Authorization verified as an execution authorization", env)
		}
	}
	if _, err := VerifyAuthorizationV1(bare, ks, "production", dig, "run-1", now); err == nil || !strings.Contains(err.Error(), "Evaluation Authorization") {
		t.Fatalf("no explanation: %v", err)
	}
	var env map[string]any
	_ = json.Unmarshal(bare, &env)
	wrapped, _ := json.Marshal(map[string]any{"authorization_id": "ea-1", "signed_evaluation_authorization": env})
	if _, err := VerifyAuthorizationV1(wrapped, ks, "production", dig, "run-1", now); err == nil || !strings.Contains(err.Error(), "Evaluation Authorization") {
		t.Fatalf("wrapped: %v", err)
	}
	// re-labelling the payload type does not help: the signature covers the type
	env["payloadType"] = AuthorizationPayloadType
	relabelled, _ := json.Marshal(env)
	if _, err := VerifyAuthorizationV1(relabelled, ks, "production", dig, "run-1", now); err == nil {
		t.Fatal("a relabelled Evaluation Authorization verified")
	}
	// a correctly signed execution authorization for an assurance-* environment is refused as well
	assurance := signAuthz(s, func(p map[string]any) { p["environment"] = "assurance-eval" })
	if _, err := VerifyAuthorizationV1(assurance, ks, "assurance-eval", dig, "run-1", now); err == nil || !strings.Contains(err.Error(), "assurance environment") {
		t.Fatalf("assurance-* productive execution: %v", err)
	}
}

package policy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

const dig = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

type signer struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newSigner(t *testing.T) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return signer{pub, priv}
}

func goodPayload(s signer) map[string]any {
	return map[string]any{
		"schema_version": DecisionSchemaV1, "decision_id": "dec-1", "decision": "ALLOW", "environment": "production", "audience": "skrun",
		"artifact_digest": dig, "policy_name": "p", "policy_digest": "sha256:" + strings.Repeat("b", 64),
		"issued_at": now.Add(-time.Minute).Format(time.RFC3339), "expires_at": now.Add(time.Hour).Format(time.RFC3339),
		"issued_by": "skgate", "key_id": KeyIDOf(s.pub),
		"runtime_policy": map[string]any{"schema_version": "1.0.0", "artifact_digest": dig, "allowed_commands": []string{"echo"}, "allowed_secrets": []string{},
			"allow_workspace_write": false, "allow_network": false, "timeout_seconds": 5, "max_output_bytes": 1024},
	}
}

func envelope(s signer, payload []byte, typ string) []byte {
	sig := ed25519.Sign(s.priv, pae(typ, payload))
	b, _ := json.Marshal(map[string]any{"payloadType": typ, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{"keyid": KeyIDOf(s.pub), "sig": base64.StdEncoding.EncodeToString(sig)}}})
	return b
}

func sign(t *testing.T, s signer, mutate func(map[string]any)) []byte {
	t.Helper()
	p := goodPayload(s)
	if mutate != nil {
		mutate(p)
	}
	raw, _ := json.Marshal(p)
	return envelope(s, raw, DecisionPayloadType)
}

func TestVerifyDecisionV1Accepts(t *testing.T) {
	s := newSigner(t)
	d, err := VerifyDecisionV1(sign(t, s, nil), SingleKey(s.pub), "production", dig, now)
	if err != nil {
		t.Fatal(err)
	}
	if d.DecisionID != "dec-1" || d.Policy.TimeoutSeconds != 5 || !d.Policy.AllowsCommand("echo") {
		t.Fatalf("%+v", d)
	}
	// the evaluate response form: envelope under signed_decision
	var env map[string]any
	_ = json.Unmarshal(sign(t, s, nil), &env)
	wrapped, _ := json.Marshal(map[string]any{"decision": "ALLOW", "signed_decision": env})
	if _, err := VerifyDecisionV1(wrapped, SingleKey(s.pub), "production", dig, now); err != nil {
		t.Fatalf("wrapped form: %v", err)
	}
}

func TestVerifyDecisionV1FailsClosed(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	good := sign(t, s, nil)
	var env map[string]any
	_ = json.Unmarshal(good, &env)
	both, _ := json.Marshal(map[string]any{"payloadType": DecisionPayloadType, "payload": env["payload"], "signatures": env["signatures"], "signed_decision": env})
	rawGood, _ := json.Marshal(goodPayload(s))
	tampered := func() []byte {
		e := map[string]any{}
		_ = json.Unmarshal(good, &e)
		e["payload"] = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(rawGood), "production", "staging000", 1)))
		b, _ := json.Marshal(e)
		return b
	}()
	dup := strings.Replace(string(rawGood), `"decision":"ALLOW"`, `"decision":"DENY","decision":"ALLOW"`, 1)
	unknown := strings.Replace(string(rawGood), `"audience"`, `"extra":1,"audience"`, 1)
	cases := map[string]struct {
		data []byte
		key  ed25519.PublicKey
		env  string
		dig  string
	}{
		"no key configured":           {good, nil, "production", dig},
		"wrong key":                   {good, other.pub, "production", dig},
		"unsigned plain policy":       {[]byte(`{"decision":"ALLOW","environment":"production","runtime_policy":{"schema_version":"1.0.0"}}`), s.pub, "production", dig},
		"envelope and wrapper":        {both, s.pub, "production", dig},
		"tampered payload":            {tampered, s.pub, "production", dig},
		"another environment":         {good, s.pub, "staging", dig},
		"runtime without environment": {good, s.pub, "", dig},
		"another artifact":            {good, s.pub, "production", "sha256:" + strings.Repeat("c", 64)},
		"no artifact digest":          {good, s.pub, "production", ""},
		"expired":                     {sign(t, s, func(p map[string]any) { p["expires_at"] = now.Add(-time.Second).Format(time.RFC3339) }), s.pub, "production", dig},
		"issued in the future":        {sign(t, s, func(p map[string]any) { p["issued_at"] = now.Add(time.Hour).Format(time.RFC3339) }), s.pub, "production", dig},
		"ten years":                   {sign(t, s, func(p map[string]any) { p["expires_at"] = now.Add(3650 * 24 * time.Hour).Format(time.RFC3339) }), s.pub, "production", dig},
		"expiry garbage":              {sign(t, s, func(p map[string]any) { p["expires_at"] = "tomorrow" }), s.pub, "production", dig},
		"DENY, signed":                {sign(t, s, func(p map[string]any) { p["decision"] = "DENY" }), s.pub, "production", dig},
		"wrong audience":              {sign(t, s, func(p map[string]any) { p["audience"] = "other" }), s.pub, "production", dig},
		"wrong schema":                {sign(t, s, func(p map[string]any) { p["schema_version"] = "skgate.decision/v2" }), s.pub, "production", dig},
		"no decision id":              {sign(t, s, func(p map[string]any) { p["decision_id"] = "" }), s.pub, "production", dig},
		"key id of another key":       {sign(t, s, func(p map[string]any) { p["key_id"] = KeyIDOf(other.pub) }), s.pub, "production", dig},
		"policy digest differs": {sign(t, s, func(p map[string]any) {
			p["runtime_policy"].(map[string]any)["artifact_digest"] = "sha256:" + strings.Repeat("d", 64)
		}), s.pub, "production", dig},
		"invalid runtime policy": {sign(t, s, func(p map[string]any) { p["runtime_policy"].(map[string]any)["timeout_seconds"] = 0 }), s.pub, "production", dig},
		"unknown runtime field":  {sign(t, s, func(p map[string]any) { p["runtime_policy"].(map[string]any)["allow_everything"] = true }), s.pub, "production", dig},
		"wrong payload type":     {envelope(s, rawGood, "application/json"), s.pub, "production", dig},
		"duplicate member":       {envelope(s, []byte(dup), DecisionPayloadType), s.pub, "production", dig},
		"unknown member":         {envelope(s, []byte(unknown), DecisionPayloadType), s.pub, "production", dig},
		"not json":               {[]byte("{"), s.pub, "production", dig},
	}
	for name, c := range cases {
		if _, err := VerifyDecisionV1(c.data, ksOf(c.key), c.env, c.dig, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := VerifyDecisionV1(good, SingleKey(s.pub), "production", dig, now); err != nil {
		t.Fatal(err)
	}
}

func ksOf(k ed25519.PublicKey) KeySet {
	if k == nil {
		return KeySet{}
	}
	return SingleKey(k)
}

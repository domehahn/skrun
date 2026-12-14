package policy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	d, err := VerifyDecisionV1(sign(t, s, nil), s.pub, "production", dig, now)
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
	if _, err := VerifyDecisionV1(wrapped, s.pub, "production", dig, now); err != nil {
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
		if _, err := VerifyDecisionV1(c.data, c.key, c.env, c.dig, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := VerifyDecisionV1(good, s.pub, "production", dig, now); err != nil {
		t.Fatal(err)
	}
}

func TestLoadProductionPolicy(t *testing.T) {
	s := newSigner(t)
	path := filepath.Join(t.TempDir(), "decision.json")
	if err := os.WriteFile(path, sign(t, s, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, d, err := LoadProductionPolicy(path, s.pub, "production", dig, now)
	if err != nil || pol.ArtifactDigest != dig || d.DecisionID != "dec-1" {
		t.Fatalf("%v %+v", err, pol)
	}
	if _, _, err := LoadProductionPolicy(path, nil, "production", dig, now); err == nil {
		t.Fatal("a production policy was loaded without any trusted key")
	}
	forged := `{"decision":"ALLOW","environment":"production","runtime_policy":{"schema_version":"1.0.0","artifact_digest":"` + dig + `","allowed_commands":["sh"],"allow_network":true,"timeout_seconds":5,"max_output_bytes":1024}}`
	_ = os.WriteFile(path, []byte(forged), 0o600)
	if _, _, err := LoadProductionPolicy(path, s.pub, "production", dig, now); err == nil {
		t.Fatal("the unsigned ALLOW text was accepted")
	}
}

func TestCheckDecisionStatus(t *testing.T) {
	d := DecisionPayloadV1{DecisionID: "dec-1", ArtifactDigest: dig, Environment: "production"}
	answer := func(code int, body string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer tok" || r.URL.Path != "/api/v1/decisions/dec-1/status" {
				w.WriteHeader(401)
				return
			}
			w.WriteHeader(code)
			_, _ = w.Write([]byte(body))
		}))
	}
	ok := answer(200, `{"decision_id":"dec-1","status":"valid","valid":true,"artifact_digest":"`+dig+`","environment":"production"}`)
	defer ok.Close()
	if err := CheckDecisionStatus(context.Background(), nil, ok.URL, "tok", d); err != nil {
		t.Fatalf("valid decision refused: %v", err)
	}
	if err := CheckDecisionStatus(context.Background(), nil, ok.URL, "wrong", d); err == nil {
		t.Error("bad token accepted")
	}
	if err := CheckDecisionStatus(context.Background(), nil, ok.URL, "", d); err == nil {
		t.Error("no token accepted")
	}
	for name, body := range map[string]string{
		"revoked":      `{"decision_id":"dec-1","status":"revoked","valid":false,"artifact_digest":"` + dig + `","environment":"production"}`,
		"valid flag":   `{"decision_id":"dec-1","status":"revoked","valid":true,"artifact_digest":"` + dig + `","environment":"production"}`,
		"other id":     `{"decision_id":"dec-2","status":"valid","valid":true,"artifact_digest":"` + dig + `","environment":"production"}`,
		"other digest": `{"decision_id":"dec-1","status":"valid","valid":true,"artifact_digest":"sha256:` + strings.Repeat("e", 64) + `","environment":"production"}`,
		"garbage":      `<html>`,
	} {
		srv := answer(200, body)
		if err := CheckDecisionStatus(context.Background(), nil, srv.URL, "tok", d); err == nil {
			t.Errorf("%s: accepted", name)
		}
		srv.Close()
	}
	nf := answer(404, `{"decision_id":"dec-1","status":"unknown","valid":false}`)
	defer nf.Close()
	if err := CheckDecisionStatus(context.Background(), nil, nf.URL, "tok", d); err == nil {
		t.Error("unknown decision accepted")
	}
	if err := CheckDecisionStatus(context.Background(), &http.Client{Timeout: 200 * time.Millisecond}, "http://203.0.113.9:8081", "tok", d); err == nil || !strings.Contains(err.Error(), "must be https") {
		t.Errorf("the bearer token may only go over https or to loopback (refused before any connection): %v", err)
	}
	if err := CheckDecisionStatus(context.Background(), &http.Client{Timeout: 200 * time.Millisecond}, "http://127.0.0.1:1", "tok", d); err == nil {
		t.Error("an unreachable skgate must refuse (fail closed)")
	}
}

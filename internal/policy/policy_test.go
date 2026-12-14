package policy

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseDecisionEnvelope(t *testing.T) {
	p := Policy{SchemaVersion: "1.0.0", ArtifactDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", AllowedCommands: []string{"echo"}, TimeoutSeconds: 1, MaxOutputBytes: 10}
	b, _ := json.Marshal(map[string]any{"runtime_policy": p})
	got, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.ArtifactDigest != p.ArtifactDigest {
		t.Fatal("wrong digest")
	}
}
func TestRejectSecretName(t *testing.T) {
	p := Policy{SchemaVersion: "1.0.0", ArtifactDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", AllowedSecrets: []string{"bad-name"}, TimeoutSeconds: 1, MaxOutputBytes: 10}
	if p.Validate() == nil {
		t.Fatal("expected error")
	}
}

func TestValidateResourceLimitsAndBroker(t *testing.T) {
	p := Policy{
		SchemaVersion:   "1.0.0",
		ArtifactDigest:  "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		AllowedCommands: []string{"echo"},
		TimeoutSeconds:  10,
		MaxOutputBytes:  1024,
		ResourceLimits:  &ResourceLimits{MaxMemoryMB: 512, MaxPIDs: 100},
		AllowedEgress:   []EgressRule{{Domain: "api.github.com", Port: 443}},
		MCPBroker:       &MCPBrokerConfig{AllowedTools: []string{"filesystem/read"}},
		PublicKey:       "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}

	badKey := p
	badKey.PublicKey = "invalid-key"
	if err := badKey.Validate(); err == nil {
		t.Fatal("expected error for invalid public key")
	}

	badLimits := p
	badLimits.ResourceLimits = &ResourceLimits{MaxMemoryMB: -10}
	if err := badLimits.Validate(); err == nil {
		t.Fatal("expected error for negative resource limit")
	}

	badEgress := p
	badEgress.AllowedEgress = []EgressRule{{Domain: ""}}
	if err := badEgress.Validate(); err == nil {
		t.Fatal("expected error for empty egress domain")
	}
}

func signedEnvelope(t *testing.T, mutate func(*DecisionEnvelope)) (DecisionEnvelope, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p := Policy{SchemaVersion: "1.0.0", ArtifactDigest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", AllowedCommands: []string{"echo"}, TimeoutSeconds: 5, MaxOutputBytes: 1024}
	env := DecisionEnvelope{DecisionID: "dec-999", Decision: "ALLOW", Environment: "production", RuntimePolicy: &p, IssuedBy: "skgate-prod", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	if mutate != nil {
		mutate(&env)
	}
	data, err := env.CanonicalBytes()
	if err != nil {
		t.Fatal(err)
	}
	env.Signature = hex.EncodeToString(ed25519.Sign(priv, data))
	return env, pub
}

func TestSignedDecisionEnvelope(t *testing.T) {
	env, pub := signedEnvelope(t, nil)
	if err := env.Verify(pub, "production", time.Now()); err != nil {
		t.Fatalf("failed to verify valid decision envelope: %v", err)
	}
	tampered := env
	tampered.Decision = "DENY"
	if err := tampered.Verify(pub, "production", time.Now()); err == nil {
		t.Fatal("expected error for tampered decision envelope")
	}
}

func TestProductionVerificationFailsClosed(t *testing.T) {
	good, pub := signedEnvelope(t, nil)
	now := time.Now()
	otherPub, _, _ := ed25519.GenerateKey(nil)
	unsigned := good
	unsigned.Signature = ""
	tamperedPolicy := good
	pp := *good.RuntimePolicy
	pp.AllowNetwork = true // the runtime policy is part of the signed bytes
	tamperedPolicy.RuntimePolicy = &pp
	noExpiry, pubNoExp := signedEnvelope(t, func(e *DecisionEnvelope) { e.ExpiresAt = "" })
	expired, pubExp := signedEnvelope(t, func(e *DecisionEnvelope) { e.ExpiresAt = now.Add(-time.Minute).UTC().Format(time.RFC3339) })
	forever, pubForever := signedEnvelope(t, func(e *DecisionEnvelope) { e.ExpiresAt = now.Add(10 * 365 * 24 * time.Hour).UTC().Format(time.RFC3339) })
	garbage, pubGarbage := signedEnvelope(t, func(e *DecisionEnvelope) { e.ExpiresAt = "tomorrow" })
	staging, pubStaging := signedEnvelope(t, func(e *DecisionEnvelope) { e.Environment = "staging" })
	deny, pubDeny := signedEnvelope(t, func(e *DecisionEnvelope) { e.Decision = "DENY" })
	for name, c := range map[string]struct {
		env DecisionEnvelope
		key ed25519.PublicKey
		e   string
	}{
		"no key configured (the old fail-open path)": {unsigned, nil, "production"}, "empty key, signed envelope": {good, ed25519.PublicKey{}, "production"},
		"unsigned envelope with a key": {unsigned, pub, "production"}, "wrong key": {good, otherPub, "production"}, "runtime policy changed after signing": {tamperedPolicy, pub, "production"},
		"no expiry": {noExpiry, pubNoExp, "production"}, "expired": {expired, pubExp, "production"}, "valid for ten years": {forever, pubForever, "production"},
		"expiry not RFC 3339": {garbage, pubGarbage, "production"}, "another environment": {staging, pubStaging, "production"}, "runtime without an environment": {good, pub, ""},
		"DENY, even signed": {deny, pubDeny, "production"},
	} {
		if err := c.env.Verify(c.key, c.e, now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := good.Verify(pub, "production", now); err != nil {
		t.Fatal(err)
	}
}

func TestLoadProductionPolicyRequiresAKeyAndAValidSignedEnvelope(t *testing.T) {
	env, pub := signedEnvelope(t, nil)
	dir := t.TempDir()
	path := filepath.Join(dir, "decision.json")
	b, _ := json.Marshal(env)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProductionPolicy(path, pub, "production", time.Now()); err != nil {
		t.Fatalf("valid production decision rejected: %v", err)
	}
	if _, err := LoadProductionPolicy(path, nil, "production", time.Now()); err == nil {
		t.Fatal("a production policy was loaded without any trusted key")
	}
	forged := `{"decision":"ALLOW","environment":"production","runtime_policy":{"schema_version":"1.0.0","artifact_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","allowed_commands":["sh"],"allow_network":true,"timeout_seconds":5,"max_output_bytes":1024}}`
	if err := os.WriteFile(path, []byte(forged), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProductionPolicy(path, nil, "production", time.Now()); err == nil {
		t.Fatal("the unsigned ALLOW text was accepted")
	}
	if _, err := LoadProductionPolicy(path, pub, "production", time.Now()); err == nil {
		t.Fatal("an unsigned envelope was accepted although a key is configured")
	}
}

package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Decision Contract v1 (see docs/DECISION_CONTRACT.md in skgate): an ALLOW decision is a DSSE envelope signed with Ed25519. The signature is
// verified over the raw payload bytes carried in the envelope, then the bytes are parsed. Nothing is re-marshalled.
const (
	DecisionPayloadType = "application/vnd.skgate.decision.v1+json"
	DecisionSchemaV1    = "skgate.decision/v1"
	DecisionAudience    = "skrun"

	maxDecisionBytes = 1 << 20
	decisionSkew     = 5 * time.Minute
)

// DecisionEnvelopeV1 is the DSSE envelope as skgate emits it.
type DecisionEnvelopeV1 struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
	Signatures  []struct {
		KeyID string `json:"keyid,omitempty"`
		Sig   string `json:"sig"`
	} `json:"signatures"`
}

// DecisionPayloadV1 is the signed content. Policy is the runtime policy skrun enforces.
type DecisionPayloadV1 struct {
	SchemaVersion string `json:"schema_version"`
	DecisionID    string `json:"decision_id"`
	Decision      string `json:"decision"`
	Environment   string `json:"environment"`
	// Tenant is optional in skgate's decision (asserted by the authenticated requester). skgate signs it when set; without this member a decision
	// with a tenant was refused as carrying an unknown member.
	Tenant         string `json:"tenant,omitempty"`
	Audience       string `json:"audience"`
	ArtifactDigest string `json:"artifact_digest"`
	// PackageDigest is the archive digest when ArtifactDigest is the tree digest of its unpacked contents (skil subject.tree_digest).
	PackageDigest  string `json:"package_digest,omitempty"`
	PolicyName     string `json:"policy_name"`
	PolicyDigest   string `json:"policy_digest"`
	EvidenceDigest string `json:"evidence_digest,omitempty"`
	IssuedAt       string `json:"issued_at"`
	ExpiresAt      string `json:"expires_at"`
	IssuedBy       string `json:"issued_by"`
	KeyID          string `json:"key_id"`
	Policy         Policy `json:"runtime_policy"`
	// ArtifactKind is absent for a skill and "hook" for a hook (artifact_kind.go). Read it through Kind().
	ArtifactKind string `json:"artifact_kind,omitempty"`
}

// KeyIDOf is skgate's key id convention: "sha256:" + hex(sha256(raw public key)).
func KeyIDOf(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// pae is the DSSE pre-authentication encoding.
func pae(payloadType string, payload []byte) []byte {
	return append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))), payload...)
}

// extractEnvelope accepts the bare envelope or skgate's evaluate response (the envelope under "signed_decision"), never both.
func extractEnvelope(data []byte) (DecisionEnvelopeV1, error) {
	return extractEnvelopeField(data, "signed_decision")
}

// extractEnvelopeField is extractEnvelope for a response that carries the envelope under another member (signed_authorization, signed_status, ...).
func extractEnvelopeField(data []byte, field string) (DecisionEnvelopeV1, error) {
	var top struct {
		PayloadType    *string
		SignedDecision *json.RawMessage
	}
	var members map[string]json.RawMessage
	if len(data) <= maxDecisionBytes {
		_ = json.Unmarshal(data, &members)
	}
	if v, ok := members[field]; ok {
		top.SignedDecision = &v
	}
	if v, ok := members["payloadType"]; ok {
		var str string
		if json.Unmarshal(v, &str) == nil {
			top.PayloadType = &str
		}
	}
	if len(data) > maxDecisionBytes {
		return DecisionEnvelopeV1{}, errors.New("decision file is too large")
	}
	if members == nil {
		return DecisionEnvelopeV1{}, errors.New("decision is not a JSON object")
	}
	raw := data
	switch {
	case top.PayloadType != nil && top.SignedDecision != nil:
		return DecisionEnvelopeV1{}, fmt.Errorf("ambiguous document: both an envelope and %s are present", field)
	case top.SignedDecision != nil:
		raw = *top.SignedDecision
	case top.PayloadType == nil:
		return DecisionEnvelopeV1{}, errors.New("not a signed decision: no DSSE envelope (an unsigned decision is never accepted)")
	}
	var env DecisionEnvelopeV1
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return DecisionEnvelopeV1{}, fmt.Errorf("decision envelope: %w", err)
	}
	return env, nil
}

// VerifyDecisionV1 returns the decision only if every check passes. Fail closed: no key, no signature, wrong type, another environment, another
// artifact, expired, or an implausible lifetime is an error. `artifactDigest` is the digest of the directory about to run.
func VerifyDecisionV1(data []byte, ks KeySet, expectedEnvironment, artifactDigest string, now time.Time) (DecisionPayloadV1, error) {
	var zero DecisionPayloadV1
	if ks.Empty() {
		return zero, errors.New("no trusted skgate public key configured: an unsigned decision is not accepted")
	}
	if expectedEnvironment == "" {
		return zero, errors.New("this runtime has no environment: a decision cannot be matched to it")
	}
	if artifactDigest == "" {
		return zero, errors.New("no artifact digest to bind the decision to")
	}
	env, err := extractEnvelope(data)
	if err != nil {
		return zero, err
	}
	if env.PayloadType == AuthorizationPayloadType {
		return zero, errors.New("this is an execution authorization, not an admission decision")
	}
	raw, key, err := ks.verify(env, DecisionPayloadType, now)
	if err != nil {
		return zero, fmt.Errorf("skgate decision: %w", err)
	}
	// From here on the bytes are authentic; they are still parsed strictly.
	if err := rejectDuplicateMembers(raw); err != nil {
		return zero, err
	}
	var p DecisionPayloadV1
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return zero, fmt.Errorf("decision payload: %w", err)
	}
	if p.SchemaVersion != DecisionSchemaV1 {
		return zero, fmt.Errorf("unsupported decision schema_version %q", p.SchemaVersion)
	}
	if err := checkDecisionPayload(p, key, expectedEnvironment, artifactDigest, now); err != nil {
		return zero, err
	}
	return p, nil
}

// checkDecisionPayload is every check of an authentic decision payload except its schema_version (shared by v1 and v1.1).
func checkDecisionPayload(p DecisionPayloadV1, key TrustedKey, expectedEnvironment, artifactDigest string, now time.Time) error {
	if p.Decision != "ALLOW" {
		return fmt.Errorf("skgate decision is %q, want ALLOW", p.Decision)
	}
	if p.Audience != DecisionAudience {
		return fmt.Errorf("decision is for audience %q, not %q", p.Audience, DecisionAudience)
	}
	if p.DecisionID == "" {
		return errors.New("decision has no decision_id")
	}
	if p.KeyID != "" && p.KeyID != key.KeyID {
		return errors.New("decision names another signing key")
	}
	if p.Environment != expectedEnvironment {
		return fmt.Errorf("decision is for environment %q, this runtime serves %q", p.Environment, expectedEnvironment)
	}
	iss, err := time.Parse(time.RFC3339, p.IssuedAt)
	if err != nil {
		return errors.New("decision issued_at is not RFC 3339")
	}
	exp, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil {
		return errors.New("decision expires_at is not RFC 3339")
	}
	if iss.After(now.Add(decisionSkew)) {
		return errors.New("decision is issued in the future")
	}
	if !now.Before(exp) {
		return errors.New("skgate decision has expired")
	}
	if !exp.After(iss) || exp.Sub(now) > maxDecisionLifetime {
		return errors.New("skgate decision claims an implausible lifetime")
	}
	if p.ArtifactDigest != p.Policy.ArtifactDigest {
		return errors.New("decision artifact_digest differs from its runtime_policy.artifact_digest")
	}
	if p.ArtifactDigest != artifactDigest {
		return fmt.Errorf("decision is for artifact %s, the directory to run is %s", p.ArtifactDigest, artifactDigest)
	}
	if err := p.Policy.Validate(); err != nil {
		return fmt.Errorf("decision runtime_policy: %w", err)
	}
	if _, err := kindOfWire(p.ArtifactKind); err != nil {
		return fmt.Errorf("decision: %w", err)
	}
	return nil
}

// rejectDuplicateMembers refuses a JSON object with two members of the same name (parsers disagree on which one wins).
func rejectDuplicateMembers(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		d, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		if d == '{' {
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				k, _ := kt.(string)
				if seen[k] {
					return fmt.Errorf("decision payload has the duplicate member %q", k)
				}
				seen[k] = true
				if err := walk(); err != nil {
					return err
				}
			}
		} else {
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
		}
		_, err = dec.Token()
		return err
	}
	return walk()
}

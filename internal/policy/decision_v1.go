package policy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
	SchemaVersion  string `json:"schema_version"`
	DecisionID     string `json:"decision_id"`
	Decision       string `json:"decision"`
	Environment    string `json:"environment"`
	Audience       string `json:"audience"`
	ArtifactDigest string `json:"artifact_digest"`
	PolicyName     string `json:"policy_name"`
	PolicyDigest   string `json:"policy_digest"`
	EvidenceDigest string `json:"evidence_digest,omitempty"`
	IssuedAt       string `json:"issued_at"`
	ExpiresAt      string `json:"expires_at"`
	IssuedBy       string `json:"issued_by"`
	KeyID          string `json:"key_id"`
	Policy         Policy `json:"runtime_policy"`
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
	var top struct {
		PayloadType    *string          `json:"payloadType"`
		SignedDecision *json.RawMessage `json:"signed_decision"`
	}
	if len(data) > maxDecisionBytes {
		return DecisionEnvelopeV1{}, errors.New("decision file is too large")
	}
	if err := json.Unmarshal(data, &top); err != nil {
		return DecisionEnvelopeV1{}, fmt.Errorf("decision is not JSON: %w", err)
	}
	raw := data
	switch {
	case top.PayloadType != nil && top.SignedDecision != nil:
		return DecisionEnvelopeV1{}, errors.New("ambiguous decision: both an envelope and signed_decision are present")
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
func VerifyDecisionV1(data []byte, pub ed25519.PublicKey, expectedEnvironment, artifactDigest string, now time.Time) (DecisionPayloadV1, error) {
	var zero DecisionPayloadV1
	if len(pub) != ed25519.PublicKeySize {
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
	if env.PayloadType != DecisionPayloadType {
		return zero, fmt.Errorf("decision payloadType %q is not %q", env.PayloadType, DecisionPayloadType)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil || len(raw) == 0 {
		return zero, errors.New("decision payload is not canonical base64")
	}
	signed := pae(env.PayloadType, raw)
	valid := false
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, signed, sig) {
			valid = true
			break
		}
	}
	if !valid {
		return zero, errors.New("skgate decision signature verification failed")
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
	if p.Decision != "ALLOW" {
		return zero, fmt.Errorf("skgate decision is %q, want ALLOW", p.Decision)
	}
	if p.Audience != DecisionAudience {
		return zero, fmt.Errorf("decision is for audience %q, not %q", p.Audience, DecisionAudience)
	}
	if p.DecisionID == "" {
		return zero, errors.New("decision has no decision_id")
	}
	if p.KeyID != "" && p.KeyID != KeyIDOf(pub) {
		return zero, errors.New("decision names another signing key")
	}
	if p.Environment != expectedEnvironment {
		return zero, fmt.Errorf("decision is for environment %q, this runtime serves %q", p.Environment, expectedEnvironment)
	}
	iss, err := time.Parse(time.RFC3339, p.IssuedAt)
	if err != nil {
		return zero, errors.New("decision issued_at is not RFC 3339")
	}
	exp, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil {
		return zero, errors.New("decision expires_at is not RFC 3339")
	}
	if iss.After(now.Add(decisionSkew)) {
		return zero, errors.New("decision is issued in the future")
	}
	if !now.Before(exp) {
		return zero, errors.New("skgate decision has expired")
	}
	if !exp.After(iss) || exp.Sub(now) > maxDecisionLifetime {
		return zero, errors.New("skgate decision claims an implausible lifetime")
	}
	if p.ArtifactDigest != p.Policy.ArtifactDigest {
		return zero, errors.New("decision artifact_digest differs from its runtime_policy.artifact_digest")
	}
	if p.ArtifactDigest != artifactDigest {
		return zero, fmt.Errorf("decision is for artifact %s, the directory to run is %s", p.ArtifactDigest, artifactDigest)
	}
	if err := p.Policy.Validate(); err != nil {
		return zero, fmt.Errorf("decision runtime_policy: %w", err)
	}
	return p, nil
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

// CheckDecisionStatus asks skgate whether the decision is still valid (not revoked, quarantined or expired). Fail closed: any error, any status
// other than valid, or an answer about another decision refuses. The bearer token is only sent over https or to a loopback host.
func CheckDecisionStatus(ctx context.Context, client *http.Client, baseURL, token string, d DecisionPayloadV1) error {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid skgate status url %q", baseURL)
	}
	if u.Scheme != "https" {
		host := u.Hostname()
		ip := net.ParseIP(host)
		if u.Scheme != "http" || !(host == "localhost" || (ip != nil && ip.IsLoopback())) {
			return errors.New("skgate status url must be https (http is only allowed to loopback)")
		}
	}
	if token == "" {
		return errors.New("a skgate bearer token is required for the status check")
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.JoinPath("api", "v1", "decisions", d.DecisionID, "status").String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("skgate status check failed: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return fmt.Errorf("skgate status check failed: %w", err)
	}
	var st struct {
		DecisionID     string `json:"decision_id"`
		Status         string `json:"status"`
		Valid          bool   `json:"valid"`
		ArtifactDigest string `json:"artifact_digest"`
		Environment    string `json:"environment"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		return fmt.Errorf("skgate status answer (HTTP %d) is not JSON", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || !st.Valid || st.Status != "valid" {
		return fmt.Errorf("skgate reports the decision as %q (HTTP %d): refusing", st.Status, resp.StatusCode)
	}
	if st.DecisionID != d.DecisionID || st.ArtifactDigest != d.ArtifactDigest || st.Environment != d.Environment {
		return errors.New("skgate status answer is about another decision")
	}
	return nil
}

package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

// Decision Contract v1.1 (skgate docs/DECISION_CONTRACT.md "v1.1"): the v1 decision plus what the gate that signed it IS. skgate signs it with the
// same decision key next to the v1 envelope, under its own payload type, and returns it as signed_decision_v1_1. skrun verifies it only when the
// operator hands the decision to `skrun exec --decision` (optional; v1 stays the contract of the execution authorization).
const (
	DecisionV11PayloadType = "application/vnd.skgate.decision.v1.1+json"
	DecisionSchemaV11      = "skgate.decision/v1.1"
	// KeyCustodyTransit is the custody a production gate signs with (decision D8).
	KeyCustodyTransit = "openbao-transit"
)

// DecisionPayloadV11 is the v1.1 payload: every v1 member plus production, gate_id and key_custody.
type DecisionPayloadV11 struct {
	DecisionPayloadV1
	Production bool   `json:"production"`
	GateID     string `json:"gate_id"`
	KeyCustody string `json:"key_custody"`
}

// GateRequirements are what this runtime demands of the gate beyond a valid signature (skgate contract.V11Requirements).
type GateRequirements struct {
	// RequireProduction refuses a decision of a gate that did not run with --production, or whose key was not in a key custody service.
	RequireProduction bool
	// GateIDs, when not empty, are the gate ids accepted.
	GateIDs []string
}

// Any reports whether a requirement is set.
func (r GateRequirements) Any() bool { return r.RequireProduction || len(r.GateIDs) > 0 }

// HasDecisionV11 reports whether doc carries a v1.1 decision (the evaluate response member signed_decision_v1_1, or a bare v1.1 envelope).
func HasDecisionV11(doc []byte) bool {
	var m map[string]json.RawMessage
	if len(doc) > maxDecisionBytes || json.Unmarshal(doc, &m) != nil {
		return false
	}
	if _, ok := m["signed_decision_v1_1"]; ok {
		return true
	}
	var pt string
	return json.Unmarshal(m["payloadType"], &pt) == nil && pt == DecisionV11PayloadType
}

// VerifyDecisionV11 verifies a v1.1 decision with every v1 check (signature over the raw bytes, strict parse, ALLOW, audience, environment,
// validity window, artifact) plus the gate requirements. doc is the bare v1.1 envelope or skgate's evaluate response.
func VerifyDecisionV11(doc []byte, ks KeySet, expectedEnvironment, artifactDigest string, now time.Time, req GateRequirements) (DecisionPayloadV11, error) {
	var zero DecisionPayloadV11
	if ks.Empty() {
		return zero, errors.New("no trusted skgate public key configured")
	}
	if expectedEnvironment == "" || artifactDigest == "" {
		return zero, errors.New("environment and artifact digest are required to bind a decision")
	}
	env, err := extractEnvelopeField(doc, "signed_decision_v1_1")
	if err != nil {
		return zero, err
	}
	raw, key, err := ks.verify(env, DecisionV11PayloadType, now)
	if err != nil {
		return zero, fmt.Errorf("skgate decision v1.1: %w", err)
	}
	if err := rejectDuplicateMembers(raw); err != nil {
		return zero, err
	}
	var p DecisionPayloadV11
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return zero, fmt.Errorf("decision v1.1 payload: %w", err)
	}
	if p.SchemaVersion != DecisionSchemaV11 {
		return zero, fmt.Errorf("unsupported decision schema_version %q", p.SchemaVersion)
	}
	if p.KeyID != key.KeyID { // v1.1 always names its key
		return zero, errors.New("decision v1.1 names another signing key")
	}
	if err := checkDecisionPayload(p.DecisionPayloadV1, key, expectedEnvironment, artifactDigest, now); err != nil {
		return zero, err
	}
	if p.GateID == "" {
		return zero, errors.New("decision v1.1 names no gate")
	}
	if req.RequireProduction {
		if !p.Production {
			return zero, fmt.Errorf("decision was made by a NON-production gate (%q)", p.GateID)
		}
		if p.KeyCustody != KeyCustodyTransit {
			return zero, fmt.Errorf("production decision signed with a %q key, not a key custody service", p.KeyCustody)
		}
	}
	if len(req.GateIDs) > 0 && !slices.Contains(req.GateIDs, p.GateID) {
		return zero, fmt.Errorf("decision is from gate %q, which this runtime does not accept", p.GateID)
	}
	return p, nil
}

// BindDecisionToAuthorization checks that a verified decision is the one the execution authorization derives from.
func BindDecisionToAuthorization(d DecisionPayloadV1, a AuthorizationPayloadV1) error {
	switch {
	case d.DecisionID != a.DecisionID:
		return fmt.Errorf("the decision %q is not the one the authorization derives from (%q)", d.DecisionID, a.DecisionID)
	case d.Environment != a.Environment || d.Tenant != a.Tenant:
		return errors.New("the decision and the authorization name different environments or tenants")
	case d.ArtifactDigest != a.ArtifactDigest:
		return errors.New("the decision and the authorization bind different artifacts")
	case d.Kind() != a.Kind():
		return errKindUnbound
	}
	dAdm := d.PackageDigest
	if dAdm == "" {
		dAdm = d.ArtifactDigest
	}
	if dAdm != a.AdmissionDigest() {
		return errors.New("the decision and the authorization name different packages")
	}
	return nil
}

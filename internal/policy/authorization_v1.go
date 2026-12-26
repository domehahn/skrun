package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Execution authorization v1 (skgate docs/DECISION_CONTRACT.md). It is NOT the admission decision: the admission decision says an artifact
// digest may be admitted and is reusable; an execution authorization says THIS run may execute THESE commands, once, until a short expiry.
// `skrun exec --production` runs only against an execution authorization and consumes it at skgate before it starts anything.
const (
	AuthorizationPayloadType = "application/vnd.skgate.execution-authorization.v1+json"
	AuthorizationSchemaV1    = "skgate.execution-authorization/v1"
	StatusPayloadType        = "application/vnd.skgate.status.v1+json"
	StatusSchemaV1           = "skgate.status/v1"
	ConsumptionPayloadType   = "application/vnd.skgate.consumption.v1+json"
	ConsumptionSchemaV1      = "skgate.consumption/v1"

	maxAuthorizationLifetime = time.Hour
	maxAuthorizationUses     = 10
)

// assuranceEnvironmentPrefix names the evaluation-only environments (skgate policy.AssuranceEnvironmentPrefix, skrun internal/evaluation).
const assuranceEnvironmentPrefix = "assurance-"

// evaluationAuthorizationPayloadType is skeval's Evaluation Authorization (internal/evaluation.PayloadType): never an execution authorization.
const evaluationAuthorizationPayloadType = "application/vnd.skeval.evaluation-authorization.v1+json"

var errEvaluationOnly = errors.New("this is an Evaluation Authorization, which authorizes an evaluation run in an assurance-* environment only (skrun exec --evaluation), never a productive execution")

var errAdmissionOnly = errors.New("this is an admission decision, which admits an artifact but authorizes no execution: request an execution authorization (POST /api/v1/execution-authorizations) for this run")

// AuthorizationPayloadV1 is the signed content of an execution authorization.
type AuthorizationPayloadV1 struct {
	SchemaVersion   string `json:"schema_version"`
	AuthorizationID string `json:"authorization_id"`
	DecisionID      string `json:"decision_id"`
	Audience        string `json:"audience"`
	Environment     string `json:"environment"`
	Tenant          string `json:"tenant,omitempty"`
	// ArtifactDigest is the digest of the directory skrun runs (with skil evidence: the tree digest). PackageDigest, when present, is the digest of
	// the package archive skgate admitted; skgate keys consumption, revocation and status by it (AdmissionDigest).
	ArtifactDigest string   `json:"artifact_digest"`
	PackageDigest  string   `json:"package_digest,omitempty"`
	PolicyDigest   string   `json:"policy_digest"`
	RunID          string   `json:"run_id"`
	TaskID         string   `json:"task_id,omitempty"`
	Commands       []string `json:"commands"`
	MaxUses        int      `json:"max_uses"`
	IssuedAt       string   `json:"issued_at"`
	ExpiresAt      string   `json:"expires_at"`
	IssuedBy       string   `json:"issued_by"`
	KeyID          string   `json:"key_id"`
	Policy         Policy   `json:"runtime_policy"`
	// Executables pins each authorized command to the binary skrun must execute (resolved path, optional sha256).
	Executables []ExecutablePin `json:"executables,omitempty"`
	// ArtifactKind is absent for a skill and "hook" for a hook (artifact_kind.go). Read it through Kind().
	ArtifactKind string `json:"artifact_kind,omitempty"`
}

// Expiry returns the parsed expires_at.
func (a AuthorizationPayloadV1) Expiry() time.Time {
	t, _ := time.Parse(time.RFC3339, a.ExpiresAt)
	return t
}

// VerifyAuthorizationV1 returns the authorization only if every check passes (offline checks; skrun then consumes it at skgate). Fail closed: no key
// set, an admission decision instead of an authorization, a bad or revoked key, another environment / artifact / run, expired, an implausible
// lifetime, or commands that do not match the runtime policy are errors. artifactDigest is the digest of the directory about to run.
func VerifyAuthorizationV1(data []byte, ks KeySet, expectedEnvironment, artifactDigest, runID string, now time.Time) (AuthorizationPayloadV1, error) {
	var zero AuthorizationPayloadV1
	if expectedEnvironment == "" || artifactDigest == "" || runID == "" {
		return zero, errors.New("environment, artifact digest and run id are all required to bind an execution authorization")
	}
	if strings.HasPrefix(expectedEnvironment, assuranceEnvironmentPrefix) {
		// assurance-* environments run evaluations only (skrun exec --evaluation with an Evaluation Authorization); skgate never admits into
		// them (its policy refuses assurance-* names in policy.environments), so a productive execution there is refused on this side too.
		return zero, fmt.Errorf("environment %q is an assurance environment: it runs evaluations only (--evaluation), never a productive execution", expectedEnvironment)
	}
	env, err := extractEnvelopeField(data, "signed_authorization")
	if err != nil {
		if dec, derr := extractEnvelopeField(data, "signed_decision"); derr == nil && dec.PayloadType == DecisionPayloadType {
			return zero, errAdmissionOnly // the whole evaluate response
		}
		if ea, eerr := extractEnvelopeField(data, "signed_evaluation_authorization"); eerr == nil && ea.PayloadType == evaluationAuthorizationPayloadType {
			return zero, errEvaluationOnly // skgate's evaluation-authorization issue response
		}
		return zero, err
	}
	if env.PayloadType == DecisionPayloadType {
		return zero, errAdmissionOnly
	}
	if env.PayloadType == evaluationAuthorizationPayloadType {
		return zero, errEvaluationOnly
	}
	raw, key, err := ks.verify(env, AuthorizationPayloadType, now)
	if err != nil {
		return zero, fmt.Errorf("execution authorization: %w", err)
	}
	if err := rejectDuplicateMembers(raw); err != nil {
		return zero, err
	}
	var p AuthorizationPayloadV1
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return zero, fmt.Errorf("execution authorization payload: %w", err)
	}
	switch {
	case p.SchemaVersion != AuthorizationSchemaV1:
		return zero, fmt.Errorf("unsupported authorization schema_version %q", p.SchemaVersion)
	case p.Audience != DecisionAudience:
		return zero, fmt.Errorf("authorization is for audience %q, not %q", p.Audience, DecisionAudience)
	case p.AuthorizationID == "" || p.DecisionID == "":
		return zero, errors.New("authorization has no authorization_id or decision_id")
	case p.KeyID != "" && p.KeyID != key.KeyID:
		return zero, errors.New("authorization names another signing key")
	case p.Environment != expectedEnvironment:
		return zero, fmt.Errorf("authorization is for environment %q, this runtime serves %q", p.Environment, expectedEnvironment)
	case p.RunID != runID:
		return zero, fmt.Errorf("authorization is bound to run %q, this is run %q", p.RunID, runID)
	case p.ArtifactDigest != artifactDigest || p.Policy.ArtifactDigest != artifactDigest:
		return zero, fmt.Errorf("authorization is for artifact %s, the directory to run is %s", p.ArtifactDigest, artifactDigest)
	case p.MaxUses < 1 || p.MaxUses > maxAuthorizationUses:
		return zero, fmt.Errorf("authorization max_uses %d is out of range", p.MaxUses)
	case len(p.Commands) == 0 || !slices.Equal(p.Commands, p.Policy.AllowedCommands):
		return zero, errors.New("authorization commands differ from its runtime_policy.allowed_commands")
	}
	iss, err := time.Parse(time.RFC3339, p.IssuedAt)
	if err != nil {
		return zero, errors.New("authorization issued_at is not RFC 3339")
	}
	exp, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil {
		return zero, errors.New("authorization expires_at is not RFC 3339")
	}
	switch {
	case iss.After(now.Add(decisionSkew)):
		return zero, errors.New("authorization is issued in the future")
	case !now.Before(exp):
		return zero, errors.New("execution authorization has expired")
	case !exp.After(iss) || exp.Sub(iss) > maxAuthorizationLifetime || exp.Sub(now) > maxAuthorizationLifetime:
		return zero, errors.New("execution authorization claims an implausible lifetime")
	case !key.activeAt(iss):
		return zero, errors.New("the signing key was not valid when the authorization was issued")
	}
	if err := p.Policy.Validate(); err != nil {
		return zero, fmt.Errorf("authorization runtime_policy: %w", err)
	}
	if p.PackageDigest != "" && !pinSHA.MatchString(p.PackageDigest) {
		return zero, errors.New("authorization package_digest is malformed")
	}
	seen := map[string]bool{}
	for _, pin := range p.Executables {
		if err := pin.validate(p.Commands); err != nil {
			return zero, fmt.Errorf("execution authorization: %w", err)
		}
		if seen[pin.Command] {
			return zero, fmt.Errorf("execution authorization pins command %q twice", pin.Command)
		}
		seen[pin.Command] = true
	}
	kind, err := kindOfWire(p.ArtifactKind)
	if err != nil {
		return zero, fmt.Errorf("execution authorization: %w", err)
	}
	if kind == KindHook {
		if err := checkHookAuthorization(p, iss, exp); err != nil {
			return zero, fmt.Errorf("execution authorization: %w", err)
		}
	}
	return p, nil
}

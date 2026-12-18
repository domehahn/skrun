package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Receipt v2 (decision D2; skillspec schemas/skrun-receipt-v2.schema.json, docs/payload-types.md §4): a DSSE envelope with payloadType
// application/vnd.skrun.receipt.v2+json and exactly one Ed25519 signature over PAE(payloadType, payload) by a receipt-signer key. The payload
// carries digests of the output, never the output. `skrun exec --production` emits only v2; v1 (Receipt, raw Ed25519 over json.Marshal) is
// still verified for one release.
const (
	PayloadTypeV2   = "application/vnd.skrun.receipt.v2+json"
	SchemaVersionV2 = "skrun.receipt/v2"

	ResultSuccess  = "SUCCESS"
	ResultFailed   = "FAILED"
	ResultTimedOut = "TIMED_OUT"
	ResultAborted  = "ABORTED"
	ResultDenied   = "DENIED"

	AbortRevoked            = "revoked"
	AbortQuarantined        = "quarantined"
	AbortRecheckFailed      = "recheck_failed"
	AbortRecheckUnavailable = "recheck_unavailable"
	AbortSignal             = "signal"

	maxEnvelopeBytes = 1 << 20
)

// TimeFormat is RFC 3339 in UTC with at most nanosecond fractions, as the schema requires.
const TimeFormat = "2006-01-02T15:04:05.999999999Z"

// FormatTime formats t for a v2 receipt.
func FormatTime(t time.Time) string { return t.UTC().Format(TimeFormat) }

type ResourceUsageV2 struct {
	DurationMS   int64 `json:"duration_ms"`
	StdoutBytes  int64 `json:"stdout_bytes"`
	StderrBytes  int64 `json:"stderr_bytes"`
	CPUMS        int64 `json:"cpu_ms,omitempty"`
	PeakMemoryKB int64 `json:"peak_memory_kb,omitempty"`
	PeakPIDs     int64 `json:"peak_pids,omitempty"`
}

type WorkloadIdentityV2 struct {
	HostID        string `json:"host_id,omitempty"`
	BinaryVersion string `json:"binary_version,omitempty"`
	Platform      string `json:"platform,omitempty"`
}

// ReceiptV2 is the signed payload. Field names and optionality follow the skillspec schema exactly (it forbids unknown members).
type ReceiptV2 struct {
	SchemaVersion                 string              `json:"schema_version"`
	ExecutionID                   string              `json:"execution_id"`
	KeyID                         string              `json:"key_id"`
	PackageDigest                 string              `json:"package_digest"`
	TreeDigest                    string              `json:"tree_digest"`
	DecisionID                    string              `json:"decision_id"`
	AuthorizationID               string              `json:"authorization_id,omitempty"`
	RunID                         string              `json:"run_id,omitempty"`
	AttemptID                     string              `json:"attempt_id,omitempty"`
	Environment                   string              `json:"environment"`
	Tenant                        string              `json:"tenant"`
	TraceParent                   string              `json:"trace_parent"`
	PolicyDigest                  string              `json:"policy_digest"`
	IsolationBackend              string              `json:"isolation_backend"`
	Mode                          string              `json:"mode,omitempty"`
	EvaluationAuthorizationID     string              `json:"evaluation_authorization_id,omitempty"`
	EvaluationAuthorizationDigest string              `json:"evaluation_authorization_digest,omitempty"`
	StartedAt                     string              `json:"started_at"`
	FinishedAt                    string              `json:"finished_at"`
	AbortedAt                     string              `json:"aborted_at,omitempty"`
	AbortReason                   string              `json:"abort_reason,omitempty"`
	Result                        string              `json:"result"`
	ExitCode                      int                 `json:"exit_code"`
	TimedOut                      bool                `json:"timed_out"`
	OutputTruncated               bool                `json:"output_truncated"`
	StdoutDigest                  string              `json:"stdout_digest,omitempty"`
	StderrDigest                  string              `json:"stderr_digest,omitempty"`
	ResourceUsage                 *ResourceUsageV2    `json:"resource_usage,omitempty"`
	DeniedActions                 []DeniedAction      `json:"denied_actions"`
	WorkloadIdentity              *WorkloadIdentityV2 `json:"workload_identity,omitempty"`
	ExecutableSHA256              string              `json:"executable_sha256,omitempty"`
}

// Envelope is the DSSE envelope of a v2 receipt.
type Envelope struct {
	PayloadType string        `json:"payloadType"`
	Payload     string        `json:"payload"`
	Signatures  []EnvelopeSig `json:"signatures"`
}

type EnvelopeSig struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

var (
	reDigest      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	reID          = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	reExecutionID = regexp.MustCompile(`^[A-Za-z0-9._:-]{16,128}$`)
	reScope       = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	reTime        = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$`)
	reTraceParent = regexp.MustCompile(`^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$`)
)

// ValidTraceParent reports whether s is a W3C traceparent the schema accepts (version 00, non-zero trace and parent ids, lowercase hex).
func ValidTraceParent(s string) bool {
	m := reTraceParent.FindStringSubmatch(s)
	return m != nil && m[1] != strings.Repeat("0", 32) && m[2] != strings.Repeat("0", 16)
}

// NewTraceParent starts a new trace (random trace and parent ids, sampled flag set).
func NewTraceParent() (string, error) {
	var b [24]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		tp := "00-" + hex.EncodeToString(b[:16]) + "-" + hex.EncodeToString(b[16:]) + "-01"
		if ValidTraceParent(tp) {
			return tp, nil
		}
	}
}

// ValidScope reports whether s is a valid environment or tenant name of a v2 receipt.
func ValidScope(s string) bool { return reScope.MatchString(s) }

// Validate checks every constraint of the skillspec schema (types are given by the struct).
func (r ReceiptV2) Validate() error {
	var errs []string
	bad := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if r.SchemaVersion != SchemaVersionV2 {
		bad("schema_version must be %q", SchemaVersionV2)
	}
	if !reExecutionID.MatchString(r.ExecutionID) {
		bad("execution_id is malformed")
	}
	if l := len(r.KeyID); l < 1 || l > 256 {
		bad("key_id is missing or too long")
	}
	for name, v := range map[string]string{"package_digest": r.PackageDigest, "tree_digest": r.TreeDigest, "policy_digest": r.PolicyDigest} {
		if !reDigest.MatchString(v) {
			bad("%s is not sha256:<64 lowercase hex>", name)
		}
	}
	for name, v := range map[string]string{"stdout_digest": r.StdoutDigest, "stderr_digest": r.StderrDigest, "executable_sha256": r.ExecutableSHA256, "evaluation_authorization_digest": r.EvaluationAuthorizationDigest} {
		if v != "" && !reDigest.MatchString(v) {
			bad("%s is not sha256:<64 lowercase hex>", name)
		}
	}
	if !reID.MatchString(r.DecisionID) {
		bad("decision_id is malformed")
	}
	for name, v := range map[string]string{"authorization_id": r.AuthorizationID, "run_id": r.RunID, "attempt_id": r.AttemptID, "evaluation_authorization_id": r.EvaluationAuthorizationID} {
		if v != "" && !reID.MatchString(v) {
			bad("%s is malformed", name)
		}
	}
	if !ValidScope(r.Environment) {
		bad("environment is malformed")
	}
	if !ValidScope(r.Tenant) {
		bad("tenant is malformed")
	}
	if !ValidTraceParent(r.TraceParent) {
		bad("trace_parent is not a W3C traceparent")
	}
	if l := len(r.IsolationBackend); l < 1 || l > 64 {
		bad("isolation_backend must have 1 to 64 characters")
	}
	for name, v := range map[string]string{"started_at": r.StartedAt, "finished_at": r.FinishedAt, "aborted_at": r.AbortedAt} {
		if (v != "" || name != "aborted_at") && !reTime.MatchString(v) {
			bad("%s is not RFC 3339 UTC", name)
		}
	}
	switch r.AbortReason {
	case "", AbortRevoked, AbortQuarantined, AbortRecheckFailed, AbortRecheckUnavailable, AbortSignal:
	default:
		bad("abort_reason %q is not in the vocabulary", r.AbortReason)
	}
	switch r.Result {
	case ResultSuccess, ResultFailed, ResultTimedOut, ResultAborted, ResultDenied:
	default:
		bad("result %q is not in the vocabulary", r.Result)
	}
	if r.ExitCode < -1 || r.ExitCode > 255 {
		bad("exit_code %d is out of range", r.ExitCode)
	}
	if r.DeniedActions == nil {
		bad("denied_actions is required")
	}
	for i, d := range r.DeniedActions {
		if len(d.Type) > 64 || len(d.Value) > 1024 || len(d.Reason) > 256 {
			bad("denied_actions[%d] is too long", i)
		}
	}
	if u := r.ResourceUsage; u != nil && (u.DurationMS < 0 || u.StdoutBytes < 0 || u.StderrBytes < 0 || u.CPUMS < 0 || u.PeakMemoryKB < 0 || u.PeakPIDs < 0) {
		bad("resource_usage has a negative value")
	}
	if w := r.WorkloadIdentity; w != nil && (len(w.HostID) > 256 || len(w.BinaryVersion) > 128 || len(w.Platform) > 64) {
		bad("workload_identity member too long")
	}
	// relations (allOf)
	if r.Result == ResultAborted && (r.AbortedAt == "" || r.AbortReason == "") || r.Result != ResultAborted && (r.AbortedAt != "" || r.AbortReason != "") {
		bad("result ABORTED and aborted_at/abort_reason go together")
	}
	if (r.Result == ResultTimedOut) != r.TimedOut {
		bad("result TIMED_OUT and timed_out go together")
	}
	if r.Result == ResultSuccess && r.ExitCode != 0 {
		bad("result SUCCESS means exit_code 0")
	}
	if r.Mode != "" {
		if r.Mode != ModeEvaluation {
			bad("mode must be %q or absent", ModeEvaluation)
		}
		if r.EvaluationAuthorizationID == "" || r.EvaluationAuthorizationDigest == "" {
			bad("an evaluation receipt names its evaluation authorization")
		}
	} else {
		if r.AuthorizationID == "" {
			bad("a production receipt names its execution authorization")
		}
		if r.EvaluationAuthorizationID != "" || r.EvaluationAuthorizationDigest != "" {
			bad("a production receipt carries no evaluation authorization")
		}
	}
	if len(errs) > 0 {
		return errors.New("receipt v2: " + strings.Join(errs, "; "))
	}
	return nil
}

func paeV2(payload []byte) []byte {
	return append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(PayloadTypeV2), PayloadTypeV2, len(payload))), payload...)
}

// SignV2 sets key_id from the signer, validates the receipt and returns the signed envelope. Nothing invalid is signed.
func SignV2(r ReceiptV2, s Signer) (Envelope, []byte, error) {
	if s == nil {
		return Envelope{}, nil, errors.New("receipt v2: no receipt signing key")
	}
	r.SchemaVersion = SchemaVersionV2
	r.KeyID = s.KeyID()
	if err := r.Validate(); err != nil {
		return Envelope{}, nil, err
	}
	payload, err := json.Marshal(r)
	if err != nil {
		return Envelope{}, nil, err
	}
	sig, err := s.SignMessage(paeV2(payload))
	if err != nil {
		return Envelope{}, nil, fmt.Errorf("receipt v2: signing failed (%s key): %w", s.Custody(), err)
	}
	if !ed25519.Verify(s.Public(), paeV2(payload), sig) {
		return Envelope{}, nil, errors.New("receipt v2: the signature does not verify under the signer's public key")
	}
	env := Envelope{PayloadType: PayloadTypeV2, Payload: base64.StdEncoding.EncodeToString(payload), Signatures: []EnvelopeSig{{KeyID: r.KeyID, Sig: base64.StdEncoding.EncodeToString(sig)}}}
	return env, payload, nil
}

// VerifyKey is one trusted receipt-signer key with its validity window.
type VerifyKey struct {
	KeyID     string
	Public    ed25519.PublicKey
	NotBefore time.Time
	NotAfter  time.Time
	Revoked   bool
}

func (k VerifyKey) activeAt(t time.Time) bool {
	return !k.Revoked && (k.NotBefore.IsZero() || !t.Before(k.NotBefore)) && (k.NotAfter.IsZero() || !t.After(k.NotAfter))
}

// IsEnvelope reports whether a receipt document is a DSSE envelope (v2) rather than a v1 receipt.
func IsEnvelope(doc []byte) bool {
	var m map[string]json.RawMessage
	if json.Unmarshal(doc, &m) != nil {
		return false
	}
	_, ok := m["payloadType"]
	return ok
}

// VerifyV2 verifies a v2 receipt envelope (docs/payload-types.md §4): payloadType first, exactly one signature, the key selected by keyid
// among the trusted keys (never by trying every key), the signature over PAE of the received payload bytes, the key valid at finished_at, then a
// strict parse (unknown and duplicate members refused), key_id equal to the signature keyid, and every schema constraint.
func VerifyV2(doc []byte, keys []VerifyKey) (ReceiptV2, error) {
	var zero ReceiptV2
	if len(doc) > maxEnvelopeBytes {
		return zero, errors.New("receipt envelope is too large")
	}
	if err := rejectDuplicateMembers(doc); err != nil {
		return zero, err
	}
	var env Envelope
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return zero, fmt.Errorf("receipt envelope: %w", err)
	}
	if env.PayloadType != PayloadTypeV2 {
		return zero, fmt.Errorf("payloadType %q is not %q", env.PayloadType, PayloadTypeV2)
	}
	if len(env.Signatures) != 1 {
		return zero, errors.New("a receipt carries exactly one signature")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil || len(raw) == 0 {
		return zero, errors.New("payload is not canonical base64")
	}
	s := env.Signatures[0]
	sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return zero, errors.New("malformed signature")
	}
	var key *VerifyKey
	for i := range keys {
		if keys[i].KeyID == s.KeyID {
			key = &keys[i]
			break
		}
	}
	if key == nil || s.KeyID == "" {
		return zero, fmt.Errorf("receipt is signed by key %q, which is not a trusted receipt key", s.KeyID)
	}
	if len(key.Public) != ed25519.PublicKeySize {
		return zero, errors.New("trusted receipt key is malformed")
	}
	if !ed25519.Verify(key.Public, paeV2(raw), sig) {
		return zero, errors.New("receipt signature verification failed")
	}
	if err := rejectDuplicateMembers(raw); err != nil {
		return zero, err
	}
	var r ReceiptV2
	pd := json.NewDecoder(bytes.NewReader(raw))
	pd.DisallowUnknownFields()
	if err := pd.Decode(&r); err != nil {
		return zero, fmt.Errorf("receipt payload: %w", err)
	}
	if r.KeyID != s.KeyID {
		return zero, errors.New("receipt key_id differs from the signature keyid")
	}
	if err := r.Validate(); err != nil {
		return zero, err
	}
	fin, err := time.Parse(time.RFC3339Nano, r.FinishedAt)
	if err != nil {
		return zero, errors.New("finished_at is not RFC 3339")
	}
	if !key.activeAt(fin) {
		return zero, errors.New("the receipt key was revoked or outside its validity window at finished_at")
	}
	return r, nil
}

// rejectDuplicateMembers refuses a JSON document with two members of the same name in one object.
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
					return fmt.Errorf("duplicate member %q", k)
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

// V2Binding is what the execution was authorized for; it is not observed by the runtime.
type V2Binding struct {
	PackageDigest, TreeDigest, DecisionID, AuthorizationID, RunID, AttemptID, Environment, Tenant, TraceParent, BinaryVersion, HostID string
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// ToV2 maps what the runtime observed (the in-process receipt rc) and the authorization binding to a v2 payload. Raw output is dropped (v2
// carries digests only). key_id is set by SignV2.
func ToV2(rc Receipt, b V2Binding) ReceiptV2 {
	r := ReceiptV2{
		SchemaVersion: SchemaVersionV2, ExecutionID: rc.ExecutionID, PackageDigest: b.PackageDigest, TreeDigest: b.TreeDigest,
		DecisionID: b.DecisionID, AuthorizationID: b.AuthorizationID, RunID: b.RunID, AttemptID: b.AttemptID, Environment: b.Environment,
		Tenant: b.Tenant, TraceParent: b.TraceParent, PolicyDigest: rc.PolicyDigest, IsolationBackend: rc.IsolationBackend,
		StartedAt: FormatTime(rc.StartedAt), FinishedAt: FormatTime(rc.FinishedAt), ExitCode: rc.ExitCode, OutputTruncated: rc.OutputTruncated,
		StdoutDigest: rc.StdoutDigest, StderrDigest: rc.StderrDigest, DeniedActions: []DeniedAction{}, ExecutableSHA256: rc.ExecutableSHA256,
	}
	if r.IsolationBackend == "" {
		r.IsolationBackend = "none" // refused before a backend was chosen
	}
	for _, d := range rc.DeniedActions {
		r.DeniedActions = append(r.DeniedActions, DeniedAction{Type: truncate(d.Type, 64), Value: truncate(d.Value, 1024), Reason: truncate(d.Reason, 256)})
	}
	if u := rc.ResourceUsage; u != nil {
		r.ResourceUsage = &ResourceUsageV2{DurationMS: u.DurationMS, StdoutBytes: u.StdoutBytes, StderrBytes: u.StderrBytes, CPUMS: u.CPUMS, PeakMemoryKB: u.PeakMemoryKB, PeakPIDs: u.PeakPIDs}
	} else {
		r.ResourceUsage = &ResourceUsageV2{DurationMS: max(0, rc.FinishedAt.Sub(rc.StartedAt).Milliseconds())}
	}
	r.WorkloadIdentity = &WorkloadIdentityV2{HostID: truncate(b.HostID, 256), BinaryVersion: truncate(b.BinaryVersion, 128)}
	if rc.WorkloadIdentity != nil {
		r.WorkloadIdentity.Platform = truncate(rc.WorkloadIdentity.Platform, 64)
	}
	switch {
	case rc.Aborted != "":
		r.Result = ResultAborted
		r.AbortReason = rc.AbortReason
		if r.AbortReason == "" {
			r.AbortReason = AbortSignal
		}
		at := rc.AbortedAt
		if at.IsZero() {
			at = rc.FinishedAt
		}
		r.AbortedAt = FormatTime(at)
		if r.ExitCode == 0 {
			r.ExitCode = -1
		}
	case rc.TimedOut:
		r.Result, r.TimedOut = ResultTimedOut, true
	case !rc.Started:
		r.Result, r.ExitCode = ResultDenied, -1
	case rc.Result == ResultSuccess && rc.ExitCode == 0:
		r.Result = ResultSuccess
	default:
		r.Result = ResultFailed
	}
	if r.ExitCode < -1 || r.ExitCode > 255 {
		r.ExitCode = -1
	}
	return r
}

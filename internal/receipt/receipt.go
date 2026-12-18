package receipt

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const SchemaVersion = "1.0.0"

type DeniedAction struct {
	Type   string `json:"type"`
	Value  string `json:"value"`
	Reason string `json:"reason"`
}
type WorkloadIdentity struct {
	HostID           string `json:"host_id,omitempty"`
	BinaryVersion    string `json:"binary_version,omitempty"`
	Platform         string `json:"platform,omitempty"`
	IsolationBackend string `json:"isolation_backend,omitempty"`
}

type ResourceUsage struct {
	StdoutBytes int64 `json:"stdout_bytes"`
	StderrBytes int64 `json:"stderr_bytes"`
	DurationMS  int64 `json:"duration_ms"`
	// CPUMS and PeakMemoryKB are measured by the kernel for the sandboxed process tree and are reported in evaluation mode only.
	CPUMS        int64 `json:"cpu_ms,omitempty"`
	PeakMemoryKB int64 `json:"peak_memory_kb,omitempty"`
	// PeakPIDs is the peak size of the sandboxed process tree as SAMPLED on Linux (a lower bound; it includes the sandbox wrappers). 0: not observed.
	PeakPIDs int64 `json:"peak_pids,omitempty"`
}

// ModeEvaluation is the receipt mode of `skrun exec --evaluation`. A receipt of production mode carries no mode member at all (so production
// receipts are byte-identical to the Decision Contract v1 ones). Anything that consumes receipts as proof of a PRODUCTION execution must refuse
// a receipt whose Mode is not empty.
const ModeEvaluation = "evaluation"

// ObservedWrite is a change the run made to the workspace, observed by skrun (not derived from policy).
type ObservedWrite struct {
	Path   string `json:"path"`
	Op     string `json:"op"` // created, modified, deleted
	SHA256 string `json:"sha256,omitempty"`
	Link   bool   `json:"link,omitempty"`
}

type Receipt struct {
	SchemaVersion   string `json:"schema_version"`
	ExecutionID     string `json:"execution_id"`
	ArtifactDigest  string `json:"artifact_digest"`
	DecisionID      string `json:"decision_id,omitempty"`
	AuthorizationID string `json:"authorization_id,omitempty"`
	RunID           string `json:"run_id,omitempty"`
	AttemptID       string `json:"attempt_id,omitempty"`
	// Aborted is set when the run was stopped from outside (revocation or a failed re-check at skgate).
	Aborted          string            `json:"aborted,omitempty"`
	PolicyDigest     string            `json:"policy_digest"`
	WorkloadIdentity *WorkloadIdentity `json:"workload_identity,omitempty"`
	IsolationBackend string            `json:"isolation_backend"`
	StartedAt        time.Time         `json:"started_at"`
	FinishedAt       time.Time         `json:"finished_at"`
	Result           string            `json:"result"`
	ExitCode         int               `json:"exit_code"`
	TimedOut         bool              `json:"timed_out"`
	OutputTruncated  bool              `json:"output_truncated"`
	Stdout           string            `json:"stdout,omitempty"`
	Stderr           string            `json:"stderr,omitempty"`
	StdoutDigest     string            `json:"stdout_digest,omitempty"`
	StderrDigest     string            `json:"stderr_digest,omitempty"`
	ResourceUsage    *ResourceUsage    `json:"resource_usage,omitempty"`
	DeniedActions    []DeniedAction    `json:"denied_actions"`
	Error            string            `json:"error,omitempty"`
	// Mode is "evaluation" for `skrun exec --evaluation` and absent for production. EvaluationAuthorizationID/Digest name the single-use Evaluation
	// Authorization that allowed the run; ExecutablePath/ExecutableSHA256 are the binary skrun resolved and started (observed, evaluation mode).
	Mode                          string          `json:"mode,omitempty"`
	EvaluationAuthorizationID     string          `json:"evaluation_authorization_id,omitempty"`
	EvaluationAuthorizationDigest string          `json:"evaluation_authorization_digest,omitempty"`
	ExecutablePath                string          `json:"executable_path,omitempty"`
	ExecutableSHA256              string          `json:"executable_sha256,omitempty"`
	ObservedWrites                []ObservedWrite `json:"observed_writes,omitempty"`
	Signature                     string          `json:"signature,omitempty"`
	SignatureAlgorithm            string          `json:"signature_algorithm,omitempty"`

	// Not part of the v1 JSON (sktrace pins the v1 member set): what receipt v2 needs from the runtime. AbortedAt/AbortReason say when and why
	// the run was stopped from outside; Started is set once the sandboxed process was started (a receipt of a run that never started is DENIED).
	AbortedAt   time.Time `json:"-"`
	AbortReason string    `json:"-"`
	Started     bool      `json:"-"`
}

func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

func (r Receipt) CanonicalBytes() ([]byte, error) {
	clone := r
	clone.Signature = ""
	clone.SignatureAlgorithm = ""
	return json.Marshal(clone)
}

func (r *Receipt) Sign(priv ed25519.PrivateKey) error {
	data, err := r.CanonicalBytes()
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, data)
	r.SignatureAlgorithm = "ed25519"
	r.Signature = hex.EncodeToString(sig)
	return nil
}

func (r Receipt) Verify(pub ed25519.PublicKey) error {
	if r.Signature == "" {
		return errors.New("receipt is not signed")
	}
	if r.SignatureAlgorithm != "ed25519" {
		return fmt.Errorf("unsupported signature algorithm %q", r.SignatureAlgorithm)
	}
	sigBytes, err := hex.DecodeString(r.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("invalid signature hex string")
	}
	data, err := r.CanonicalBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, data, sigBytes) {
		return errors.New("receipt signature verification failed")
	}
	return nil
}

// Package evaluation implements skrun's side of Evaluation Authorization v1 (skeval docs/EVALUATION_AUTHORIZATION.md, sections 3, 4 and 7):
// `skrun exec --evaluation` runs ONE named artifact tree, once, inside the isolated assurance sandbox to collect observations. It is not an
// admission decision and not an execution authorization (different payload type, different audience), it needs no skgate decision, and it can never
// produce a receipt that passes for a production execution (receipt mode "evaluation").
package evaluation

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/domehahn/skrun/internal/policy"
)

const (
	PayloadType   = "application/vnd.skeval.evaluation-authorization.v1+json"
	SchemaVersion = "skeval.evaluation-authorization/v1"
	// Audience is what an Evaluation Authorization presented to skrun must name.
	Audience = "skrun-evaluation"
	// MaxLifetime is the longest validity (and the longest remaining validity) of an Evaluation Authorization.
	MaxLifetime = time.Hour
	// AssurancePrefix is the mandatory prefix of the environment; a production name is refused.
	AssurancePrefix = "assurance-"

	skew = 5 * time.Minute
)

type Grants struct {
	Execution bool `json:"execution"`
	Admission bool `json:"admission"`
	Promotion bool `json:"promotion"`
}

type ModelBudget struct {
	MaxRequests     int `json:"max_requests"`
	MaxInputTokens  int `json:"max_input_tokens"`
	MaxOutputTokens int `json:"max_output_tokens"`
}

type Limits struct {
	TimeoutSeconds int   `json:"timeout_seconds"`
	MaxMemoryMB    int   `json:"max_memory_mb"`
	MaxPIDs        int   `json:"max_pids"`
	MaxOutputBytes int64 `json:"max_output_bytes"`
	MaxCPUSeconds  int   `json:"max_cpu_seconds"`
	// MaxExecutions is how many sandbox executions (one per case of the specification) this single Evaluation Authorization pays for; each
	// execution spends one use of the ledger (attempt id), and the (max_executions+1)th is refused.
	MaxExecutions int `json:"max_executions"`
}

// ExecutablePin pins one binary (a command or an interpreter) an evaluation may start, by base name and the sha256 of the file skrun resolves.
type ExecutablePin struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type Capabilities struct {
	Network         string       `json:"network"` // none | stub-only
	Secrets         []string     `json:"secrets"` // must be empty
	ProductionData  bool         `json:"production_data"`
	HostCredentials bool         `json:"host_credentials"`
	DockerSocket    bool         `json:"docker_socket"`
	WorkspaceWrite  bool         `json:"workspace_write"`
	Model           string       `json:"model"` // scripted | provider
	ModelBudget     *ModelBudget `json:"model_budget,omitempty"`
	Limits          Limits       `json:"limits"`
	// Executables are the binaries the evaluation may start (the command and its interpreters). At least one is required: an evaluation never runs
	// whatever happens to be on the PATH.
	Executables []ExecutablePin `json:"executables"`
}

// Payload mirrors skeval pkg/evalauth.Payload.
type Payload struct {
	SchemaVersion   string       `json:"schema_version"`
	AuthorizationID string       `json:"authorization_id"`
	Purpose         string       `json:"purpose"`
	Environment     string       `json:"environment"`
	Audience        string       `json:"audience"`
	ArtifactDigest  string       `json:"artifact_digest"`
	PackageDigest   string       `json:"package_digest,omitempty"`
	SpecDigest      string       `json:"spec_digest"`
	SuiteDigest     string       `json:"suite_digest"`
	RunnerKeyID     string       `json:"runner_key_id"`
	TaskID          string       `json:"task_id"`
	RunID           string       `json:"run_id"`
	IssuedAt        string       `json:"issued_at"`
	ExpiresAt       string       `json:"expires_at"`
	Capabilities    Capabilities `json:"capabilities"`
	Grants          Grants       `json:"grants"`
	IssuedBy        string       `json:"issued_by"`
	KeyID           string       `json:"key_id"`
}

var (
	idRe     = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

	ErrReplay = errors.New("evaluation authorization was already used (every execution it pays for is spent, or this attempt already ran)")
)

// Verified is a validated Evaluation Authorization.
type Verified struct {
	Payload Payload
	// Digest is sha256 of the exact signed payload bytes (recorded in the receipt and in skeval's record).
	Digest string
}

// Expectation is what the consuming skrun requires the authorization to be bound to.
type Expectation struct {
	// Environment is the assurance-* environment this skrun serves (--environment).
	Environment string
	// ArtifactDigest is the digest of the directory about to run, recomputed by skrun.
	ArtifactDigest string
	// RunnerKeyID is the identity of the evaluation runner this skrun invocation acts for (--runner-key-id).
	RunnerKeyID string
	Now         time.Time
	// Keys are the trusted evaluation-authorizer keys (--evaluation-key-file). Never the skgate decision key.
	Keys policy.KeySet
}

// Verify applies every rule of section 4 of EVALUATION_AUTHORIZATION.md except single use (ReplayStore). Everything fails closed. `doc` is the bare
// DSSE envelope; a skgate decision, an execution authorization or any other payload type is refused at the payload type check, before parsing.
func Verify(doc []byte, e Expectation) (*Verified, error) {
	if !strings.HasPrefix(e.Environment, AssurancePrefix) || len(e.Environment) == len(AssurancePrefix) {
		return nil, fmt.Errorf("--environment %q is not an %s<name> environment: an evaluation never runs in a production environment", e.Environment, AssurancePrefix)
	}
	if !digestRe.MatchString(e.ArtifactDigest) {
		return nil, errors.New("no artifact digest to bind the authorization to")
	}
	if !digestRe.MatchString(e.RunnerKeyID) {
		return nil, errors.New("--runner-key-id (sha256:<hex key id of the evaluation runner>) is required")
	}
	if e.Keys.Empty() {
		return nil, errors.New("no trusted evaluation-authorizer key configured (--evaluation-key-file)")
	}
	var p Payload
	key, raw, err := e.Keys.VerifySignedRaw(doc, "signed_evaluation_authorization", PayloadType, e.Now, &p)
	if err != nil {
		return nil, fmt.Errorf("evaluation authorization: %w", err)
	}
	if err := p.validate(e, key); err != nil {
		return nil, fmt.Errorf("evaluation authorization: %w", err)
	}
	return &Verified{Payload: p, Digest: policy.DigestOf(raw)}, nil
}

func (p *Payload) validate(e Expectation, key policy.TrustedKey) error {
	if p.SchemaVersion != SchemaVersion {
		return fmt.Errorf("schema_version %q", p.SchemaVersion)
	}
	if p.KeyID != key.KeyID {
		return errors.New("payload key_id does not match the signing key")
	}
	if !idRe.MatchString(p.AuthorizationID) || !idRe.MatchString(p.TaskID) || !idRe.MatchString(p.RunID) {
		return errors.New("authorization_id, task_id and run_id are required and must be plain identifiers")
	}
	if p.Purpose != "evaluation" {
		return fmt.Errorf("purpose %q is not evaluation", p.Purpose)
	}
	if !strings.HasPrefix(p.Environment, AssurancePrefix) || p.Environment != e.Environment {
		return fmt.Errorf("environment %q is not this assurance environment %q", p.Environment, e.Environment)
	}
	if p.Audience != Audience {
		return fmt.Errorf("audience %q, want %q", p.Audience, Audience)
	}
	if !digestRe.MatchString(p.ArtifactDigest) || p.ArtifactDigest != e.ArtifactDigest {
		return fmt.Errorf("artifact digest %q is not the tree about to run (%s)", p.ArtifactDigest, e.ArtifactDigest)
	}
	if p.PackageDigest != "" && !digestRe.MatchString(p.PackageDigest) {
		return errors.New("package_digest malformed")
	}
	if !digestRe.MatchString(p.SpecDigest) || !digestRe.MatchString(p.SuiteDigest) {
		return errors.New("spec_digest and suite_digest must be sha256 digests")
	}
	if p.RunnerKeyID != e.RunnerKeyID {
		return errors.New("authorization was issued to another runner")
	}
	iat, err1 := time.Parse(time.RFC3339, p.IssuedAt)
	exp, err2 := time.Parse(time.RFC3339, p.ExpiresAt)
	if err1 != nil || err2 != nil {
		return errors.New("issued_at/expires_at must be RFC 3339")
	}
	switch {
	case iat.After(e.Now.Add(skew)) || e.Now.Before(iat.Add(-skew)):
		return errors.New("authorization is not yet valid")
	case !e.Now.Before(exp):
		return errors.New("authorization has expired")
	case !exp.After(iat) || exp.Sub(iat) > MaxLifetime || exp.Sub(e.Now) > MaxLifetime:
		return errors.New("authorization lifetime exceeds one hour")
	case !key.ActiveAt(iat):
		return errors.New("the signing key was not valid when the authorization was issued")
	}
	if p.Grants != (Grants{}) {
		return errors.New("an evaluation authorization grants no execution, admission or promotion")
	}
	return p.Capabilities.validate()
}

func (c *Capabilities) validate() error {
	switch c.Network {
	case "none":
	case "stub-only":
		return errors.New("network \"stub-only\" needs a runner-provided stub endpoint, which skrun cannot bind into the sandbox yet: the authorization must say network \"none\"")
	default:
		return fmt.Errorf("network %q is not allowed", c.Network)
	}
	if len(c.Secrets) != 0 {
		return errors.New("secrets must be empty")
	}
	if c.ProductionData || c.HostCredentials || c.DockerSocket {
		return errors.New("production data, host credentials and docker socket are never granted")
	}
	switch c.Model {
	case "scripted":
		if c.ModelBudget != nil {
			return errors.New("model_budget only applies to model=provider")
		}
	case "provider":
		b := c.ModelBudget
		if b == nil || b.MaxRequests <= 0 || b.MaxInputTokens <= 0 || b.MaxOutputTokens <= 0 {
			return errors.New("provider mode requires an explicit positive model_budget")
		}
	default:
		return fmt.Errorf("model %q", c.Model)
	}
	if len(c.Executables) == 0 || len(c.Executables) > 32 {
		return errors.New("the authorization pins no executable (capabilities.executables)")
	}
	seenPin := map[string]bool{}
	for _, x := range c.Executables {
		if x.Name == "" || x.Name != filepath.Base(x.Name) || x.Name == "." || x.Name == ".." || !digestRe.MatchString(x.SHA256) || seenPin[x.Name] {
			return fmt.Errorf("executable pin %q is malformed or duplicated (a base name and sha256:<hex>)", x.Name)
		}
		seenPin[x.Name] = true
	}
	l := c.Limits
	if l.TimeoutSeconds < 1 || l.TimeoutSeconds > 600 || l.MaxMemoryMB < 1 || l.MaxMemoryMB > 4096 || l.MaxPIDs < 1 || l.MaxPIDs > 512 ||
		l.MaxOutputBytes < 1 || l.MaxOutputBytes > 16<<20 || l.MaxCPUSeconds < 1 || l.MaxCPUSeconds > 600 || l.MaxExecutions < 1 || l.MaxExecutions > 256 {
		return errors.New("limits missing or outside the permitted range")
	}
	return nil
}

// Profile is the runtime policy skrun FORCES for an evaluation run, derived from the authorization only: the artifact is read-only, the workspace
// is writable only when the authorization says so, no network, no secrets, a cleared environment and the limits of the authorization.
func (v *Verified) Profile(command string) policy.Policy {
	p, _ := v.NarrowedProfile(command, Narrow{})
	return p
}

// Narrow lets the runner ask for LESS than the authorization grants for one execution (a case with a shorter timeout, a smaller memory budget, a
// read-only workspace). Zero values mean "as granted"; a value above the grant is refused, never clamped silently.
type Narrow struct {
	TimeoutSeconds   int
	MaxOutputBytes   int64
	MaxMemoryMB      int
	MaxPIDs          int
	NoWorkspaceWrite bool
}

// NarrowedProfile is Profile with the per-execution narrowing applied.
func (v *Verified) NarrowedProfile(command string, n Narrow) (policy.Policy, error) {
	c := v.Payload.Capabilities
	l := c.Limits
	pick := func(name string, want, granted int64) (int64, error) {
		if want == 0 {
			return granted, nil
		}
		if want < 0 || want > granted {
			return 0, fmt.Errorf("%s %d exceeds the authorization (%d)", name, want, granted)
		}
		return want, nil
	}
	var err error
	var t, o, m, pi int64
	if t, err = pick("timeout_seconds", int64(n.TimeoutSeconds), int64(l.TimeoutSeconds)); err != nil {
		return policy.Policy{}, err
	}
	if o, err = pick("max_output_bytes", n.MaxOutputBytes, l.MaxOutputBytes); err != nil {
		return policy.Policy{}, err
	}
	if m, err = pick("max_memory_mb", int64(n.MaxMemoryMB), int64(l.MaxMemoryMB)); err != nil {
		return policy.Policy{}, err
	}
	if pi, err = pick("max_pids", int64(n.MaxPIDs), int64(l.MaxPIDs)); err != nil {
		return policy.Policy{}, err
	}
	return policy.Policy{
		SchemaVersion:       policy.SchemaVersion,
		ArtifactDigest:      v.Payload.ArtifactDigest,
		AllowedCommands:     []string{filepath.Base(command)},
		AllowedSecrets:      []string{},
		AllowWorkspaceWrite: c.WorkspaceWrite && !n.NoWorkspaceWrite,
		AllowNetwork:        false,
		TimeoutSeconds:      int(t),
		MaxOutputBytes:      o,
		ResourceLimits: &policy.ResourceLimits{
			MaxMemoryMB: int(m), MaxPIDs: int(pi), MaxCPUSeconds: l.MaxCPUSeconds,
			MaxFDs: 256,
		},
	}, nil
}

// ReplayStore is the ledger of spent uses. One Evaluation Authorization pays for max_executions sandbox executions (one per case); every execution
// presents an attempt id and spends one numbered use slot with an exclusive create, so no use can be spent twice, the (max_executions+1)th execution
// is refused, and the same attempt id can never run twice. Crash safe: a use spent before the command starts is never given back.
type ReplayStore struct{ Dir string }

func (r ReplayStore) Consume(id, attempt string, maxExecutions int) error {
	if r.Dir == "" || !idRe.MatchString(id) || !idRe.MatchString(attempt) || maxExecutions < 1 || maxExecutions > 256 {
		return errors.New("replay store not configured (--evaluation-replay-dir), or authorization id, attempt id or max_executions invalid")
	}
	dir := filepath.Join(r.Dir, id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// the attempt id is spent first: the same attempt can never run twice, whatever slot it would get
	af, err := os.OpenFile(filepath.Join(dir, "attempt-"+attempt), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return ErrReplay
		}
		return err
	}
	_ = af.Close()
	for i := 1; i <= maxExecutions; i++ {
		f, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf("use-%03d", i)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return err
		}
		_, _ = f.WriteString(attempt + "\n")
		return f.Close()
	}
	return ErrReplay
}

// RunnerKeyID is the key id (sha256:<hex of the raw public key>) skeval uses for its runner key.
func RunnerKeyID(pub ed25519.PublicKey) string { return policy.KeyIDOf(pub) }

// CheckExecutable refuses a binary the authorization does not pin: the file skrun resolved for command must have exactly the pinned sha256 under its base
// name. The sandbox then starts exactly that file.
func (v *Verified) CheckExecutable(command, resolvedSHA256 string) error {
	name := filepath.Base(command)
	for _, x := range v.Payload.Capabilities.Executables {
		if x.Name == name {
			if x.SHA256 != resolvedSHA256 {
				return fmt.Errorf("executable %q has sha256 %s, the authorization pins %s", name, resolvedSHA256, x.SHA256)
			}
			return nil
		}
	}
	return fmt.Errorf("executable %q is not pinned by the authorization", name)
}

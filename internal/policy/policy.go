package policy

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

const SchemaVersion = "1.0.0"

var secretName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

type ResourceLimits struct {
	MaxMemoryMB int `json:"max_memory_mb,omitempty"`
	MaxCPUs     int `json:"max_cpus,omitempty"`
	MaxPIDs     int `json:"max_pids,omitempty"`
	MaxFDs      int `json:"max_fds,omitempty"`
}

type EgressRule struct {
	Domain string `json:"domain"`
	Port   int    `json:"port,omitempty"`
}

type MCPBrokerConfig struct {
	AllowedTools []string `json:"allowed_tools,omitempty"`
	ServerURI    string   `json:"server_uri,omitempty"`
}

type Policy struct {
	SchemaVersion       string           `json:"schema_version"`
	ArtifactDigest      string           `json:"artifact_digest"`
	AllowedCommands     []string         `json:"allowed_commands"`
	AllowedSecrets      []string         `json:"allowed_secrets"`
	AllowWorkspaceWrite bool             `json:"allow_workspace_write"`
	ReadPaths           []string         `json:"read_paths,omitempty"`
	WritePaths          []string         `json:"write_paths,omitempty"`
	DeletePaths         []string         `json:"delete_paths,omitempty"`
	TmpPaths            []string         `json:"tmp_paths,omitempty"`
	AllowNetwork        bool             `json:"allow_network"`
	AllowedEgress       []EgressRule     `json:"allowed_egress,omitempty"`
	ResourceLimits      *ResourceLimits  `json:"resource_limits,omitempty"`
	MCPBroker           *MCPBrokerConfig `json:"mcp_broker,omitempty"`
	PublicKey           string           `json:"public_key,omitempty"`
	TimeoutSeconds      int              `json:"timeout_seconds"`
	MaxOutputBytes      int64            `json:"max_output_bytes"`
}

type DecisionEnvelope struct {
	DecisionID    string  `json:"decision_id"`
	Decision      string  `json:"decision"`
	Environment   string  `json:"environment"`
	RuntimePolicy *Policy `json:"runtime_policy"`
	Signature     string  `json:"signature,omitempty"`
	IssuedBy      string  `json:"issued_by,omitempty"`
	// ExpiresAt (RFC 3339) bounds the lifetime of the decision. It is part of the signed bytes; production verification requires it.
	ExpiresAt string `json:"expires_at,omitempty"`
}

func (env DecisionEnvelope) CanonicalBytes() ([]byte, error) {
	clone := env
	clone.Signature = ""
	return json.Marshal(clone)
}

// maxDecisionLifetime bounds how long a signed decision may be valid, whatever the signer wrote.
const maxDecisionLifetime = 7 * 24 * time.Hour

// Verify checks a skgate decision envelope for execution. Fail closed: a decision is only good if it is ALLOW, signed by the configured skgate key
// (no key configured is an error, never "no check"), made for the environment this runtime serves, not expired and not issued for an unreasonably
// long time. `now` is injected for tests.
func (env DecisionEnvelope) Verify(pubKey ed25519.PublicKey, expectedEnvironment string, now time.Time) error {
	if env.Decision != "ALLOW" {
		return fmt.Errorf("skgate decision is %q, want ALLOW", env.Decision)
	}
	if len(pubKey) != ed25519.PublicKeySize {
		return errors.New("no trusted skgate public key configured: an unsigned decision is not accepted")
	}
	if expectedEnvironment == "" || env.Environment != expectedEnvironment {
		return fmt.Errorf("decision is for environment %q, this runtime serves %q", env.Environment, expectedEnvironment)
	}
	if env.Signature == "" {
		return errors.New("skgate decision envelope is missing signature")
	}
	sigBytes, err := hex.DecodeString(env.Signature)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return errors.New("invalid decision envelope signature hex string")
	}
	data, err := env.CanonicalBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pubKey, data, sigBytes) {
		return errors.New("skgate decision envelope signature verification failed")
	}
	if env.ExpiresAt == "" {
		return errors.New("decision envelope has no expires_at: it would be valid forever")
	}
	exp, err := time.Parse(time.RFC3339, env.ExpiresAt)
	if err != nil {
		return errors.New("decision envelope expires_at is not RFC 3339")
	}
	if !now.Before(exp) {
		return errors.New("skgate decision has expired")
	}
	if exp.Sub(now) > maxDecisionLifetime {
		return errors.New("skgate decision claims a lifetime beyond the permitted maximum")
	}
	return nil
}

func Load(path string) (Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	return Parse(b)
}
func Parse(b []byte) (Policy, error) {
	var env DecisionEnvelope
	if err := json.Unmarshal(b, &env); err == nil && env.RuntimePolicy != nil {
		if err := env.RuntimePolicy.Validate(); err != nil {
			return Policy{}, err
		}
		return *env.RuntimePolicy, nil
	}
	var p Policy
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("parse runtime policy: %w", err)
	}
	if err := p.Validate(); err != nil {
		return Policy{}, err
	}
	return p, nil
}
func LoadProductionPolicy(path string, pubKey ed25519.PublicKey, environment string, now time.Time) (Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Policy{}, err
	}
	var env DecisionEnvelope
	if err := json.Unmarshal(b, &env); err != nil || env.RuntimePolicy == nil {
		return Policy{}, fmt.Errorf("production mode requires a valid skgate decision envelope: %w", err)
	}
	if err := env.Verify(pubKey, environment, now); err != nil {
		return Policy{}, fmt.Errorf("production decision envelope validation failed: %w", err)
	}
	if err := env.RuntimePolicy.Validate(); err != nil {
		return Policy{}, err
	}
	return *env.RuntimePolicy, nil
}
func (p Policy) Validate() error {
	if p.SchemaVersion != SchemaVersion {
		return fmt.Errorf("unsupported schema_version %q", p.SchemaVersion)
	}
	if !strings.HasPrefix(p.ArtifactDigest, "sha256:") || len(p.ArtifactDigest) != 71 {
		return fmt.Errorf("artifact_digest must be sha256:<64 hex>")
	}
	if _, err := hex.DecodeString(strings.TrimPrefix(p.ArtifactDigest, "sha256:")); err != nil {
		return fmt.Errorf("artifact_digest: %w", err)
	}
	if p.TimeoutSeconds <= 0 || p.TimeoutSeconds > 86400 {
		return fmt.Errorf("timeout_seconds must be between 1 and 86400")
	}
	if p.MaxOutputBytes <= 0 || p.MaxOutputBytes > 1<<30 {
		return fmt.Errorf("max_output_bytes must be between 1 and 1073741824")
	}
	for _, c := range p.AllowedCommands {
		if strings.TrimSpace(c) == "" || strings.ContainsAny(c, "/\\") {
			return fmt.Errorf("allowed command must be a basename, got %q", c)
		}
	}
	for _, s := range p.AllowedSecrets {
		if !secretName.MatchString(s) {
			return fmt.Errorf("invalid secret environment name %q", s)
		}
	}
	if p.ResourceLimits != nil {
		if p.ResourceLimits.MaxMemoryMB < 0 || p.ResourceLimits.MaxCPUs < 0 || p.ResourceLimits.MaxPIDs < 0 || p.ResourceLimits.MaxFDs < 0 {
			return fmt.Errorf("resource limits values must be non-negative")
		}
	}
	for _, e := range p.AllowedEgress {
		if strings.TrimSpace(e.Domain) == "" {
			return fmt.Errorf("allowed egress domain cannot be empty")
		}
		if e.Port < 0 || e.Port > 65535 {
			return fmt.Errorf("invalid egress port %d", e.Port)
		}
	}
	if p.MCPBroker != nil {
		for _, tool := range p.MCPBroker.AllowedTools {
			if strings.TrimSpace(tool) == "" {
				return fmt.Errorf("allowed MCP tool cannot be empty")
			}
		}
	}
	if p.PublicKey != "" {
		if len(p.PublicKey) != 64 {
			return fmt.Errorf("public_key must be 64 hex characters Ed25519 public key")
		}
		if _, err := hex.DecodeString(p.PublicKey); err != nil {
			return fmt.Errorf("invalid public_key hex: %w", err)
		}
	}
	return nil
}
func (p Policy) AllowsCommand(name string) bool { return slices.Contains(p.AllowedCommands, name) }
func (p Policy) Digest() string {
	b, _ := json.Marshal(p)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

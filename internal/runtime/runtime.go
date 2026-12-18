package runtime

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/domehahn/skrun/internal/artifact"
	"github.com/domehahn/skrun/internal/broker"
	"github.com/domehahn/skrun/internal/fsperm"
	"github.com/domehahn/skrun/internal/policy"
	"github.com/domehahn/skrun/internal/receipt"
)

type Request struct {
	Policy                 policy.Policy
	ArtifactDir, Workspace string
	Command                string
	Args                   []string
	Production             bool
	CaptureOutput          bool
	SignKey                ed25519.PrivateKey
	// Context, when set, bounds the run from outside (skrun cancels it when skgate revokes the decision mid-run). The policy timeout applies on top.
	Context context.Context
	// Pin is the executable the signed execution authorization pins for the command (production). The command must resolve to exactly that path
	// (and digest) when the runtime starts it; otherwise the run is refused. AllowUnpinned is the explicit operator override for a command without a pin.
	// TempDir is the per-run private temporary directory (created 0700 by Execute, removed after the run). It is the only place besides the
	// workspace (when the policy allows writing) a sandboxed process may write; TMPDIR points at it.
	TempDir       string
	Pin           *policy.ExecutablePin
	AllowUnpinned bool
	// Binding is copied into the receipt: which skgate decision, execution authorization, run and attempt this execution was authorized by.
	Binding Binding
	// Mode is receipt.ModeEvaluation for `skrun exec --evaluation` (empty: production or development). In evaluation mode the receipt also carries
	// the Evaluation Authorization that allowed the run, the executable skrun resolved (path, sha256), the workspace writes it observed and the
	// kernel's accounting of the process tree.
	Mode                          string
	EvaluationAuthorizationID     string
	EvaluationAuthorizationDigest string
	// Usage, when set, is filled by the backend with the CPU time and peak memory of the sandboxed process tree.
	Usage *Usage
	// Secrets are the values of the policy's allowed secrets, resolved by the caller through a secret provider (skvault in production). They
	// reach the sandboxed process only as files (Linux bubblewrap: copied from a pipe fd into a tmpfs at /run/secrets; other backends: a 0400 file
	// in the per-run private temp directory), named by <NAME>_FILE in its environment. A value is never put into a command line or an
	// environment variable, and never read from the ambient environment by the runtime.
	Secrets map[string]string
}

// SecretsDir is where the Linux sandbox sees the secret files.
const SecretsDir = "/run/secrets"

// Binding ties an execution to the skgate objects that authorized it.
type Binding struct{ DecisionID, AuthorizationID, RunID, AttemptID string }
type Backend interface {
	Name() string
	Secure() bool
	Run(context.Context, Request, io.Writer, io.Writer) error
}

type limitedBuffer struct {
	buf       bytes.Buffer
	max       int64
	n         int64
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	l.n += int64(len(p))
	remaining := l.max - int64(l.buf.Len())
	if remaining > 0 {
		n := int64(len(p))
		if n > remaining {
			n = remaining
		}
		_, _ = l.buf.Write(p[:n])
	}
	if l.n > l.max {
		l.truncated = true
	}
	return len(p), nil
}

func Execute(req Request) (rc receipt.Receipt, runErr error) {
	started := time.Now().UTC()
	rc = receipt.Receipt{SchemaVersion: receipt.SchemaVersion, ExecutionID: newID(), DecisionID: req.Binding.DecisionID, AuthorizationID: req.Binding.AuthorizationID, RunID: req.Binding.RunID, AttemptID: req.Binding.AttemptID, ArtifactDigest: req.Policy.ArtifactDigest, PolicyDigest: req.Policy.Digest(), StartedAt: started, Result: "FAILED", ExitCode: -1, DeniedActions: []receipt.DeniedAction{}}

	defer func() {
		if len(req.SignKey) > 0 {
			_ = rc.Sign(req.SignKey)
		}
	}()

	base := filepath.Base(req.Command)
	if !req.Policy.AllowsCommand(base) {
		rc.DeniedActions = append(rc.DeniedActions, receipt.DeniedAction{Type: "command", Value: base, Reason: "command is not allowed by runtime policy"})
		rc.Error = "command denied"
		rc.FinishedAt = time.Now().UTC()
		return rc, fmt.Errorf("command %q denied by policy", base)
	}

	// Materialize snapshot to eliminate TOCTOU disk mutation race conditions
	snapDir, snapDigest, cleanup, err := artifact.MaterializeSnapshot(req.ArtifactDir)
	if err != nil {
		rc.Error = err.Error()
		rc.FinishedAt = time.Now().UTC()
		return rc, fmt.Errorf("artifact snapshot materialization failed: %w", err)
	}
	defer cleanup()

	if snapDigest != req.Policy.ArtifactDigest {
		rc.Error = "artifact digest mismatch"
		rc.FinishedAt = time.Now().UTC()
		return rc, fmt.Errorf("artifact snapshot digest mismatch: policy=%s actual=%s", req.Policy.ArtifactDigest, snapDigest)
	}
	req.ArtifactDir = snapDir

	// Interpose Egress and MCP Brokers
	egressBroker := broker.NewEgressBroker(req.Policy)
	if !req.Policy.AllowNetwork {
		rc.DeniedActions = append(rc.DeniedActions, receipt.DeniedAction{Type: "network", Value: "all", Reason: "network access is disabled by policy"})
	} else if len(req.Policy.AllowedEgress) > 0 {
		for _, e := range req.Policy.AllowedEgress {
			if ok, reason := egressBroker.AuthorizeEgress(e.Domain, e.Port); !ok {
				rc.DeniedActions = append(rc.DeniedActions, receipt.DeniedAction{Type: "egress", Value: e.Domain, Reason: reason})
			}
		}
	}

	mcpBroker := broker.NewMCPBroker(req.Policy)
	if req.Policy.MCPBroker != nil {
		for _, tool := range req.Policy.MCPBroker.AllowedTools {
			if ok, reason := mcpBroker.AuthorizeTool(tool); !ok {
				rc.DeniedActions = append(rc.DeniedActions, receipt.DeniedAction{Type: "mcp_tool", Value: tool, Reason: reason})
			}
		}
	}

	var absCmd string
	switch {
	case req.Pin != nil:
		// Re-checked here, right before the start: PATH or the binary may have changed since skrun exec resolved it. The pinned path is what runs.
		if absCmd, err = req.Pin.Check(req.Command); err != nil {
			rc.Error = err.Error()
			rc.FinishedAt = time.Now().UTC()
			return rc, fmt.Errorf("executable pin: %w", err)
		}
	case req.Production && !req.AllowUnpinned:
		err = errors.New("production run without an executable pin from the execution authorization")
		rc.Error = err.Error()
		rc.FinishedAt = time.Now().UTC()
		return rc, err
	default:
		if absCmd, err = exec.LookPath(req.Command); err != nil {
			rc.Error = err.Error()
			rc.FinishedAt = time.Now().UTC()
			return rc, err
		}
	}
	req.Command = absCmd
	evaluation := req.Mode == receipt.ModeEvaluation
	if evaluation {
		rc.Mode, rc.EvaluationAuthorizationID, rc.EvaluationAuthorizationDigest = req.Mode, req.EvaluationAuthorizationID, req.EvaluationAuthorizationDigest
		rc.ExecutablePath = absCmd
		if sum, err := artifact.FileSHA256(absCmd); err == nil {
			rc.ExecutableSHA256 = sum
		}
	}
	for name := range req.Secrets {
		if !slices.Contains(req.Policy.AllowedSecrets, name) {
			rc.Error = "secret not allowed by policy"
			rc.FinishedAt = time.Now().UTC()
			return rc, fmt.Errorf("secret %q is not among the policy's allowed_secrets", name)
		}
	}
	privTmp, err := os.MkdirTemp("", "skrun-run-*")
	if err != nil {
		rc.Error = err.Error()
		rc.FinishedAt = time.Now().UTC()
		return rc, fmt.Errorf("per-run temp dir: %w", err)
	}
	defer os.RemoveAll(privTmp)
	// owner-only on every platform: MkdirTemp's 0700 means nothing on Windows, where the directory would inherit the parent's DACL instead
	if err := fsperm.MakePrivateDir(privTmp); err != nil {
		rc.Error = err.Error()
		rc.FinishedAt = time.Now().UTC()
		return rc, fmt.Errorf("per-run temp dir: %w", err)
	}
	if privTmp, err = filepath.EvalSymlinks(privTmp); err != nil { // the sandbox matches resolved paths (/var -> /private/var)
		rc.Error = err.Error()
		rc.FinishedAt = time.Now().UTC()
		return rc, err
	}
	req.TempDir = privTmp
	backend, err := selectBackend(req.Production)
	if err != nil {
		rc.Error = err.Error()
		rc.FinishedAt = time.Now().UTC()
		return rc, err
	}
	rc.IsolationBackend = backend.Name()
	rc.WorkloadIdentity = &receipt.WorkloadIdentity{
		BinaryVersion:    "1.0.0",
		Platform:         runtime.GOOS + "/" + runtime.GOARCH,
		IsolationBackend: backend.Name(),
	}

	parent := req.Context
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(req.Policy.TimeoutSeconds)*time.Second)
	defer cancel()
	out := &limitedBuffer{max: req.Policy.MaxOutputBytes}
	errOut := &limitedBuffer{max: req.Policy.MaxOutputBytes}
	var wsBefore map[string]wsEntry
	if evaluation {
		if wsBefore, err = snapshotWorkspace(req.Workspace); err != nil {
			rc.Error = "workspace snapshot: " + err.Error()
			rc.FinishedAt = time.Now().UTC()
			return rc, fmt.Errorf("workspace snapshot: %w", err)
		}
	}
	rc.Started = true
	err = backend.Run(ctx, req, out, errOut)
	if evaluation {
		if wsAfter, serr := snapshotWorkspace(req.Workspace); serr != nil {
			rc.Error = "workspace snapshot after the run: " + serr.Error()
			if err == nil {
				err = fmt.Errorf("workspace snapshot after the run: %w", serr)
			}
		} else {
			rc.ObservedWrites = diffWorkspace(wsBefore, wsAfter)
			if rc.ObservedWrites == nil {
				rc.ObservedWrites = []receipt.ObservedWrite{}
			}
		}
	}

	rawOut := out.buf.String()
	rawErr := errOut.buf.String()

	outSum := sha256.Sum256([]byte(rawOut))
	errSum := sha256.Sum256([]byte(rawErr))
	rc.StdoutDigest = "sha256:" + hex.EncodeToString(outSum[:])
	rc.StderrDigest = "sha256:" + hex.EncodeToString(errSum[:])

	rc.ResourceUsage = &receipt.ResourceUsage{
		StdoutBytes: int64(len(rawOut)),
		StderrBytes: int64(len(rawErr)),
		DurationMS:  time.Since(started).Milliseconds(),
	}

	if evaluation && req.Usage != nil {
		rc.ResourceUsage.CPUMS, rc.ResourceUsage.PeakMemoryKB, rc.ResourceUsage.PeakPIDs = req.Usage.CPUMS, req.Usage.PeakMemoryKB, req.Usage.PeakPIDs
	}
	if req.CaptureOutput || !req.Production {
		rc.Stdout = rawOut
		rc.Stderr = rawErr
	}

	rc.OutputTruncated = out.truncated || errOut.truncated
	rc.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded) && parent.Err() == nil
	if cause := context.Cause(parent); cause != nil && !errors.Is(cause, context.Canceled) {
		rc.Aborted = cause.Error()
		rc.AbortedAt = time.Now().UTC()
		var ae interface {
			AbortReason() string
			AbortedAt() time.Time
		}
		if errors.As(cause, &ae) {
			rc.AbortReason, rc.AbortedAt = ae.AbortReason(), ae.AbortedAt()
		}
	}
	rc.FinishedAt = time.Now().UTC()
	if err == nil {
		rc.Result = "SUCCESS"
		rc.ExitCode = 0
		return rc, nil
	}
	rc.Error = err.Error()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		rc.ExitCode = ee.ExitCode()
	} else if rc.TimedOut {
		rc.ExitCode = 124
	}
	return rc, err
}

func selectBackend(production bool) (Backend, error) {
	if production {
		b, err := secureBackend()
		if err != nil {
			return nil, err
		}
		if b == nil || !b.Secure() {
			return nil, fmt.Errorf("no production-grade isolation backend available on %s", runtime.GOOS)
		}
		return b, nil
	}
	return processBackend{}, nil
}

type processBackend struct{}

func (processBackend) Name() string { return "process-dev" }
func (processBackend) Secure() bool { return false }
func (processBackend) Run(ctx context.Context, req Request, stdout, stderr io.Writer) error {
	cmd := exec.CommandContext(ctx, req.Command, req.Args...)
	cmd.Dir = req.Workspace
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Env = filteredEnvTmp(req.Policy, req.TempDir)
	senv, err := writeSecretFiles(req)
	if err != nil {
		return err
	}
	cmd.Env = append(cmd.Env, senv...)
	return cmd.Run()
}

// filteredEnv is the whole environment of a sandboxed process: nothing of the host's environment except PATH. Secrets are not part of it (see
// Request.Secrets); in particular the ambient SKRUN_SECRET_* variables of the host are never read here.
func filteredEnv(p policy.Policy) []string {
	return []string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent", "LANG=C.UTF-8"}
}

// writeSecretFiles writes each secret to a 0400 file in a 0700 directory inside the per-run private temp directory (removed after the run) and
// returns the <NAME>_FILE variables naming them. Used by the backends that cannot copy from a file descriptor into the sandbox. On Windows the
// mode bits are only the read-only attribute; the files are owner-only through the DACL fsperm.MakePrivateDir put on the per-run directory.
func writeSecretFiles(req Request) ([]string, error) {
	if len(req.Secrets) == 0 {
		return nil, nil
	}
	if req.TempDir == "" {
		return nil, errors.New("secrets need the per-run private temp directory")
	}
	dir := filepath.Join(req.TempDir, "secrets")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	env := []string{"SKRUN_SECRETS_DIR=" + dir}
	for _, name := range sortedKeys(req.Secrets) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(req.Secrets[name]), 0o400); err != nil {
			return nil, fmt.Errorf("secret %s: %w", name, err)
		}
		env = append(env, name+"_FILE="+p)
	}
	return env, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// filteredEnvTmp is filteredEnv plus TMPDIR pointing at the per-run private temp directory.
func filteredEnvTmp(p policy.Policy, tmp string) []string {
	env := filteredEnv(p)
	if tmp != "" {
		env = append(env, "TMPDIR="+tmp)
	}
	return env
}
func newID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("exec-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
func cleanAbs(path string) (string, error) {
	a, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	a = filepath.Clean(a)
	if strings.TrimSpace(a) == "" {
		return "", fmt.Errorf("empty path")
	}
	return a, nil
}

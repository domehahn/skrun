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
	"strings"
	"time"

	"github.com/domehahn/skrun/internal/artifact"
	"github.com/domehahn/skrun/internal/broker"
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
}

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
	privTmp, err := os.MkdirTemp("", "skrun-run-*")
	if err != nil {
		rc.Error = err.Error()
		rc.FinishedAt = time.Now().UTC()
		return rc, fmt.Errorf("per-run temp dir: %w", err)
	}
	defer os.RemoveAll(privTmp)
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
	return cmd.Run()
}

func filteredEnv(p policy.Policy) []string {
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=/nonexistent", "LANG=C.UTF-8"}
	for _, name := range p.AllowedSecrets {
		if v, ok := os.LookupEnv("SKRUN_SECRET_" + name); ok {
			env = append(env, name+"="+v)
		}
	}
	return env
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

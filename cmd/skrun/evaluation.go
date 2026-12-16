package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/domehahn/skrun/internal/artifact"
	"github.com/domehahn/skrun/internal/evaluation"
	"github.com/domehahn/skrun/internal/policy"
	"github.com/domehahn/skrun/internal/receipt"
	run "github.com/domehahn/skrun/internal/runtime"
)

// evalExecArgs are the flags of `skrun exec --evaluation`.
type evalExecArgs struct {
	authorizationFile, keyFile, replayDir, runnerKeyID, environment  string
	runID, receiptPath, signKeyFile, artifactDir, workspace, pkgFile string
	captureOutput                                                    bool
	attemptID                                                        string
	narrow                                                           evaluation.Narrow
	// flags that belong to other modes and must be absent
	conflicting []string
}

// execEvaluation is `skrun exec --evaluation` (skeval docs/EVALUATION_AUTHORIZATION.md, section 7): it verifies an Evaluation Authorization, spends it
// (single use, before anything starts), forces the evaluation sandbox profile derived from the authorization, runs the command in the production-grade
// sandbox and writes a signed receipt with mode "evaluation".
//
// It needs no skgate decision and no skgate: the authorization is the assurance authority's (evaluation-authorizer key), not an admission decision.
// It cannot be used to run anything "for production": the receipt is marked, `skrun receipt verify` refuses it unless asked for mode evaluation, and
// the authorization is useless to `exec --production` (other payload type and audience).
func execEvaluation(a evalExecArgs, cmdArgs []string, digest string) error {
	if len(a.conflicting) > 0 {
		return fmt.Errorf("--evaluation cannot be combined with %s: an evaluation run is neither a development run nor a production run", strings.Join(a.conflicting, ", "))
	}
	if a.authorizationFile == "" || a.keyFile == "" || a.replayDir == "" || a.runnerKeyID == "" || a.environment == "" {
		return errors.New("--evaluation requires --evaluation-authorization, --evaluation-key-file, --evaluation-replay-dir, --runner-key-id and --environment assurance-<name>")
	}
	if a.signKeyFile == "" && os.Getenv("SKRUN_SIGNING_KEY") == "" {
		return errors.New("--evaluation requires a receipt signing key (--sign-key-file): an unsigned evaluation receipt is worthless to the verifier")
	}
	ks, err := policy.LoadKeySet(a.keyFile)
	if err != nil {
		return fmt.Errorf("--evaluation-key-file: %w", err)
	}
	doc, err := os.ReadFile(a.authorizationFile)
	if err != nil {
		return fmt.Errorf("--evaluation-authorization: %w", err)
	}
	ea, err := evaluation.Verify(doc, evaluation.Expectation{Environment: a.environment, ArtifactDigest: digest, RunnerKeyID: a.runnerKeyID, Now: time.Now(), Keys: ks})
	if err != nil {
		return fmt.Errorf("evaluation authorization refused: %w", err)
	}
	if a.runID != "" && a.runID != ea.Payload.RunID {
		return fmt.Errorf("--run-id %q is not the run the authorization is bound to (%q)", a.runID, ea.Payload.RunID)
	}
	command := cmdArgs[0]
	pol, err := ea.NarrowedProfile(command, a.narrow)
	if err != nil {
		return fmt.Errorf("evaluation authorization refused: %w", err)
	}
	if a.attemptID == "" {
		return errors.New("--evaluation requires --attempt-id (unique per execution: every case of the specification is one execution)")
	}
	if !pol.AllowsCommand(filepath.Base(command)) { // always true by construction; kept so a future change cannot silently drop the check
		return fmt.Errorf("command %q is not allowed", command)
	}
	abs, lerr := exec.LookPath(command)
	if lerr != nil {
		return fmt.Errorf("command %q not found: %w", command, lerr)
	}
	sum, serr := artifact.FileSHA256(abs)
	if serr != nil {
		return fmt.Errorf("cannot hash the executable %s: %w", abs, serr)
	}
	if err := ea.CheckExecutable(command, sum); err != nil {
		return fmt.Errorf("evaluation authorization refused: %w", err)
	}
	if a.pkgFile != "" {
		if ea.Payload.PackageDigest == "" {
			return errors.New("--package was given but the authorization names no package_digest to check it against")
		}
		if err := verifyArchive(a.pkgFile, ea.Payload.PackageDigest, ea.Payload.ArtifactDigest); err != nil {
			return err
		}
	}
	// Single use: spent BEFORE anything starts, a crash afterwards does not unconsume it.
	if err := (evaluation.ReplayStore{Dir: a.replayDir}).Consume(ea.Payload.AuthorizationID, a.attemptID, ea.Payload.Capabilities.Limits.MaxExecutions); err != nil {
		return fmt.Errorf("evaluation authorization not consumed, refusing to run: %w", err)
	}
	fmt.Printf("evaluation authorization: %s task: %s run: %s\n", ea.Payload.AuthorizationID, ea.Payload.TaskID, ea.Payload.RunID)

	keyHex := os.Getenv("SKRUN_SIGNING_KEY")
	if a.signKeyFile != "" {
		b, err := os.ReadFile(a.signKeyFile)
		if err != nil {
			return fmt.Errorf("failed to read --sign-key-file: %w", err)
		}
		keyHex = string(b)
	}
	keyBytes, err := hex.DecodeString(strings.TrimSpace(keyHex))
	if err != nil || len(keyBytes) != ed25519.PrivateKeySize {
		return errors.New("invalid signing key: must be hex-encoded Ed25519 private key (64 bytes)")
	}
	var usage run.Usage
	req := run.Request{
		Policy: pol, ArtifactDir: a.artifactDir, Workspace: a.workspace, Command: command, Args: cmdArgs[1:],
		Production: true, AllowUnpinned: true, // the sandbox is the production-grade one; the binary is recorded (path, sha256) in the receipt instead of pinned
		CaptureOutput: a.captureOutput, SignKey: ed25519.PrivateKey(keyBytes), Usage: &usage,
		Mode: receipt.ModeEvaluation, EvaluationAuthorizationID: ea.Payload.AuthorizationID, EvaluationAuthorizationDigest: ea.Digest,
		Binding: run.Binding{RunID: ea.Payload.RunID, AttemptID: a.attemptID},
		Context: context.Background(),
	}
	if _, lerr := exec.LookPath(command); lerr != nil {
		return fmt.Errorf("command %q not found: %w", command, lerr)
	}
	rc, runErr := run.Execute(req)
	b, _ := json.MarshalIndent(rc, "", "  ")
	b = append(b, '\n')
	if err := os.WriteFile(a.receiptPath, b, 0o600); err != nil {
		return err
	}
	fmt.Printf("receipt: %s\n", a.receiptPath)
	return runErr
}

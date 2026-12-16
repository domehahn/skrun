package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/domehahn/skrun/internal/artifact"
	"github.com/domehahn/skrun/internal/evaluation"
	"github.com/domehahn/skrun/internal/gate"
	"github.com/domehahn/skrun/internal/policy"
	run "github.com/domehahn/skrun/internal/runtime"
)

func execCmd(args []string) error {
	split := -1
	for i, a := range args {
		if a == "--" {
			split = i
			break
		}
	}
	if split < 0 || split == len(args)-1 {
		return errors.New("usage: skrun exec [flags] -- <command> [args...]")
	}
	flagArgs, cmdArgs := args[:split], args[split+1:]
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	pp := fs.String("policy", "", "runtime policy JSON (development only; refused with --production)")
	art := fs.String("artifact-dir", "", "artifact directory")
	workspace := fs.String("workspace", ".", "workspace directory")
	receiptPath := fs.String("receipt", "runtime-receipt.json", "receipt output")
	signKeyFile := fs.String("sign-key-file", "", "path to file containing hex-encoded Ed25519 private key")
	skgateKeyFile := fs.String("skgate-key-file", "", "skgate decision public key: a hex Ed25519 public key, or a JSON key set with validity windows and revocation (rotation)")
	captureOutput := fs.Bool("capture-output", false, "capture raw stdout/stderr in receipt (defaults to false in production)")
	authzFile := fs.String("authorization", "", "production: the skgate execution authorization for this run (the admission decision alone is refused)")
	runID := fs.String("run-id", "", "production: the run id the authorization is bound to")
	attemptID := fs.String("attempt-id", "", "production: idempotency key of this attempt (default: random). Re-use it to retry the SAME attempt after a lost response or restart; another attempt needs another use")
	gateURL := fs.String("skgate-url", "", "production: skgate base URL; the authorization is consumed there before anything runs (https, or http to loopback)")
	tokenFile := fs.String("skgate-token-file", "", "file with the skgate runner bearer token (default: env SKRUN_SKGATE_TOKEN)")
	recheck := fs.Duration("recheck-interval", 30*time.Second, "production: re-check the decision at skgate this often while the run is in flight and abort it when it is revoked or cannot be confirmed (0 disables; the policy timeout still bounds the run)")
	pkgFile := fs.String("package", "", "production: the package archive (.tgz/.zip) the artifact directory was unpacked from; skrun verifies that unpacking it reproduces the directory digest the authorization binds (and its package_digest)")
	allowUnpinned := fs.Bool("allow-unpinned-executables", false, "production: run a command although the authorization pins no executable for it (the binary is then whatever PATH resolves to; refused by default)")
	prod := fs.Bool("production", false, "require production-grade isolation")
	environment := fs.String("environment", "production", "environment this runtime serves; an authorization for another environment is refused (production mode); evaluation mode needs assurance-<name>")
	evalMode := fs.Bool("evaluation", false, "evaluation mode: run ONE artifact tree once in the isolated assurance sandbox against a skeval Evaluation Authorization (no skgate decision; the receipt has mode \"evaluation\")")
	evalAuthz := fs.String("evaluation-authorization", "", "evaluation: the signed Evaluation Authorization (DSSE application/vnd.skeval.evaluation-authorization.v1+json)")
	evalKeys := fs.String("evaluation-key-file", "", "evaluation: trusted evaluation-authorizer public key(s): hex key or JSON key set (never the skgate decision key)")
	evalReplay := fs.String("evaluation-replay-dir", "", "evaluation: directory of the single-use ledger (one file per consumed authorization id)")
	narrowTimeout := fs.Int("narrow-timeout-seconds", 0, "evaluation: run with a SHORTER timeout than the authorization grants (above the grant is refused)")
	narrowOutput := fs.Int64("narrow-max-output-bytes", 0, "evaluation: smaller output limit than granted")
	narrowMem := fs.Int("narrow-max-memory-mb", 0, "evaluation: smaller memory limit than granted")
	narrowPIDs := fs.Int("narrow-max-pids", 0, "evaluation: smaller process limit than granted")
	narrowNoWrite := fs.Bool("narrow-no-workspace-write", false, "evaluation: read-only workspace even if the authorization grants writes")
	runnerKeyID := fs.String("runner-key-id", "", "evaluation: key id (sha256:<hex>) of the evaluation runner this invocation acts for; the authorization must be issued to it")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if *art == "" {
		return errors.New("--artifact-dir is required")
	}
	if !*evalMode && (*evalAuthz != "" || *evalKeys != "" || *evalReplay != "" || *runnerKeyID != "") {
		return errors.New("--evaluation-authorization, --evaluation-key-file, --evaluation-replay-dir and --runner-key-id are only meaningful with --evaluation")
	}

	// The digest of the directory that is about to run is computed first: a production authorization is bound to exactly it.
	got, err := artifact.DigestDirectory(*art)
	if err != nil {
		return fmt.Errorf("artifact integrity: %w", err)
	}

	if *evalMode {
		var conflicting []string
		for name, set := range map[string]bool{"--production": *prod, "--policy": *pp != "", "--authorization": *authzFile != "", "--skgate-url": *gateURL != "",
			"--skgate-key-file": *skgateKeyFile != "", "--skgate-token-file": *tokenFile != "", "--allow-unpinned-executables": *allowUnpinned} {
			if set {
				conflicting = append(conflicting, name)
			}
		}
		sortStrings(conflicting)
		return execEvaluation(evalExecArgs{authorizationFile: *evalAuthz, keyFile: *evalKeys, replayDir: *evalReplay, runnerKeyID: *runnerKeyID, environment: *environment,
			runID: *runID, attemptID: *attemptID, narrow: evaluation.Narrow{TimeoutSeconds: *narrowTimeout, MaxOutputBytes: *narrowOutput, MaxMemoryMB: *narrowMem, MaxPIDs: *narrowPIDs, NoWorkspaceWrite: *narrowNoWrite}, receiptPath: *receiptPath, signKeyFile: *signKeyFile, artifactDir: *art, workspace: *workspace, pkgFile: *pkgFile, captureOutput: *captureOutput,
			conflicting: conflicting}, cmdArgs, got)
	}

	var (
		pol     policy.Policy
		execPin *policy.ExecutablePin
		authz   policy.AuthorizationPayloadV1
		client  *gate.Client
		attempt string
	)
	if *prod {
		if *pp != "" {
			return errors.New("--policy is not accepted with --production: a production run needs a skgate execution authorization (--authorization)")
		}
		if *authzFile == "" || *runID == "" || *gateURL == "" || *skgateKeyFile == "" {
			return errors.New("--production requires --authorization, --run-id, --skgate-url and --skgate-key-file")
		}
		ks, err := policy.LoadKeySet(*skgateKeyFile)
		if err != nil {
			return fmt.Errorf("--skgate-key-file: %w", err)
		}
		data, err := os.ReadFile(*authzFile)
		if err != nil {
			return fmt.Errorf("--authorization: %w", err)
		}
		if authz, err = policy.VerifyAuthorizationV1(data, ks, *environment, got, *runID, time.Now()); err != nil {
			return fmt.Errorf("production mode authorization validation failed: %w", err)
		}
		pol = authz.Policy
		token := os.Getenv("SKRUN_SKGATE_TOKEN")
		if *tokenFile != "" {
			tb, err := os.ReadFile(*tokenFile)
			if err != nil {
				return fmt.Errorf("failed to read --skgate-token-file: %w", err)
			}
			token = strings.TrimSpace(string(tb))
		}
		client = &gate.Client{BaseURL: *gateURL, Token: token, Keys: ks}
		// A command the policy denies must not burn the authorization.
		if !pol.AllowsCommand(filepath.Base(cmdArgs[0])) {
			return fmt.Errorf("command %q is not among the authorized commands %v", filepath.Base(cmdArgs[0]), pol.AllowedCommands)
		}
		// The executable the authorization pins must be what PATH resolves to now; checked BEFORE the authorization is consumed.
		if pin, ok := authz.PinFor(cmdArgs[0]); ok {
			if _, err := pin.Check(cmdArgs[0]); err != nil {
				return fmt.Errorf("executable pin: %w", err)
			}
			execPin = &pin
		} else if !*allowUnpinned {
			return fmt.Errorf("the authorization pins no executable for %q: refusing to run whatever PATH resolves to (policy runtime.executables in skgate; --allow-unpinned-executables overrides)", filepath.Base(cmdArgs[0]))
		}
		if *pkgFile != "" {
			if err := verifyPackageArchive(*pkgFile, authz); err != nil {
				return err
			}
		} else if authz.PackageDigest != "" {
			fmt.Println("note: no --package given; the archive-to-directory mapping of this authorization is not re-verified by skrun")
		}
		if *attemptID != "" {
			attempt = *attemptID
		} else {
			b := make([]byte, 16)
			if _, err := rand.Read(b); err != nil {
				return err
			}
			attempt = hex.EncodeToString(b)
		}
		fmt.Printf("authorization: %s run: %s attempt: %s\n", authz.AuthorizationID, authz.RunID, attempt)
		// Consume BEFORE anything runs. Any failure (skgate down, spent, revoked, expired, other run, unverifiable answer) refuses the run.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		cons, err := client.Consume(ctx, authz, attempt)
		cancel()
		if err != nil {
			return fmt.Errorf("execution authorization not consumed, refusing to run: %w", err)
		}
		fmt.Printf("consumed: use %d of %d (replay=%v)\n", cons.UseNumber, cons.MaxUses, cons.Replay)
	} else {
		if *authzFile != "" || *gateURL != "" {
			return errors.New("--authorization and --skgate-url are only meaningful with --production")
		}
		if *pp == "" {
			return errors.New("--policy is required")
		}
		if pol, err = policy.Load(*pp); err != nil {
			return err
		}
	}
	if got != pol.ArtifactDigest {
		return fmt.Errorf("artifact digest mismatch: policy=%s actual=%s", pol.ArtifactDigest, got)
	}

	var privKey ed25519.PrivateKey
	keyHex := ""
	if *signKeyFile != "" {
		b, err := os.ReadFile(*signKeyFile)
		if err != nil {
			return fmt.Errorf("failed to read --sign-key-file: %w", err)
		}
		keyHex = strings.TrimSpace(string(b))
	} else if envKey := os.Getenv("SKRUN_SIGNING_KEY"); envKey != "" {
		keyHex = strings.TrimSpace(envKey)
	}
	if keyHex != "" {
		keyBytes, err := hex.DecodeString(keyHex)
		if err != nil || len(keyBytes) != ed25519.PrivateKeySize {
			return errors.New("invalid signing key: must be hex-encoded Ed25519 private key (64 bytes)")
		}
		privKey = ed25519.PrivateKey(keyBytes)
	}

	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	monitorDone := make(chan struct{})
	if *prod && *recheck > 0 {
		go func() {
			defer close(monitorDone)
			gate.Monitor(ctx, *recheck, 3, func(c context.Context) (gate.StatusResult, error) {
				rc, cc := context.WithTimeout(c, 10*time.Second)
				defer cc()
				return client.Status(rc, authz.DecisionID, authz.AdmissionDigest(), authz.Environment)
			}, cancel)
		}()
	} else {
		close(monitorDone)
	}

	req := run.Request{
		Policy:        pol,
		ArtifactDir:   *art,
		Workspace:     *workspace,
		Command:       cmdArgs[0],
		Args:          cmdArgs[1:],
		Production:    *prod,
		CaptureOutput: *captureOutput,
		SignKey:       privKey,
		Context:       ctx,
	}
	if *prod {
		req.Pin, req.AllowUnpinned = execPin, *allowUnpinned
		req.Binding = run.Binding{DecisionID: authz.DecisionID, AuthorizationID: authz.AuthorizationID, RunID: authz.RunID, AttemptID: attempt}
	}
	rc, runErr := run.Execute(req)
	cancel(nil)
	<-monitorDone
	b, _ := json.MarshalIndent(rc, "", "  ")
	b = append(b, '\n')
	if err := os.WriteFile(*receiptPath, b, 0o600); err != nil {
		return err
	}
	fmt.Printf("receipt: %s\n", *receiptPath)
	if *prod {
		// Post-run record at skgate: audit evidence that the consumed attempt finished and what it produced. The use was spent at Consume, so a
		// failure here is reported but does not change the outcome of the run.
		sum := sha256.Sum256(b)
		cctx, cc := context.WithTimeout(context.Background(), 10*time.Second)
		if err := client.Complete(cctx, authz.AuthorizationID, attempt, rc.Result, "sha256:"+hex.EncodeToString(sum[:])); err != nil {
			fmt.Fprintln(os.Stderr, "warning: receipt not recorded at skgate:", err)
		}
		cc()
	}
	return runErr
}

// verifyPackageArchive checks an execution authorization's package binding (see verifyArchive).
func verifyPackageArchive(archive string, authz policy.AuthorizationPayloadV1) error {
	return verifyArchive(archive, authz.PackageDigest, authz.ArtifactDigest)
}

// verifyArchive checks, before anything is consumed, that the archive is the package the authorization was issued for (sha256 equals
// packageDigest when one is named) and that unpacking it yields exactly the directory digest the authorization binds (treeDigest).
func verifyArchive(archive, packageDigest, treeDigest string) error {
	if packageDigest != "" {
		pd, err := artifact.FileSHA256(archive)
		if err != nil {
			return fmt.Errorf("--package: %w", err)
		}
		if pd != packageDigest {
			return fmt.Errorf("--package has digest %s but the authorization is for package %s", pd, packageDigest)
		}
	}
	td, err := artifact.DigestArchive(archive)
	if err != nil {
		return fmt.Errorf("--package: %w", err)
	}
	if td != treeDigest {
		return fmt.Errorf("unpacking --package yields tree digest %s, not the %s the authorization binds", td, treeDigest)
	}
	return nil
}

func sortStrings(s []string) { sort.Strings(s) }

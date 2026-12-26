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
	"github.com/domehahn/skrun/internal/receipt"
	run "github.com/domehahn/skrun/internal/runtime"
	"github.com/domehahn/skrun/internal/secret"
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
	signKeyFile := fs.String("sign-key-file", "", "receipt signing key: file with a hex-encoded Ed25519 private key (production: mode 0600; SKRUN_SIGNING_KEY is refused there)")
	transitAddr := fs.String("receipt-transit-addr", "", "production: sign receipts with an OpenBao/Vault Transit key at this address (https; http only to loopback) instead of a key file")
	transitKey := fs.String("receipt-transit-key", "", "Transit key name of the receipt key (default skrun-receipt)")
	transitMount := fs.String("receipt-transit-mount", "", "Transit mount (default transit)")
	transitTokenFile := fs.String("receipt-transit-token-file", "", "file with the Transit token (default: env SKRUN_TRANSIT_TOKEN)")
	transitCA := fs.String("receipt-transit-ca-file", "", "PEM CA bundle pinning the Transit service")
	traceParent := fs.String("trace-parent", "", "W3C traceparent of the run recorded in the receipt (default: env TRACEPARENT, else a new trace)")
	decisionFile := fs.String("decision", "", "production, optional: the skgate admission decision (evaluate response) the authorization derives from; verified (v1.1 when present) and bound to the authorization")
	requireProdGate := fs.Bool("require-production-gate", false, "production: the --decision must be a Decision Contract v1.1 decision of a gate running with --production and a Transit-held key")
	gateIDs := fs.String("gate-id", "", "production: comma-separated skgate gate ids accepted for --decision (v1.1 gate_id)")
	vaultURL := fs.String("vault-url", "", "production: skvault base URL; allowed secrets are redeemed from skvault leases (never from SKRUN_SECRET_* env)")
	vaultTokenFile := fs.String("vault-token-file", "", "file with the skvault runner token (default: env SKRUN_SKVAULT_TOKEN)")
	vaultLeases := fs.String("vault-leases-file", "", "0600 JSON file {\"<SECRET>\": \"<lease token>\"} with this run's skvault leases")
	vaultCA := fs.String("vault-ca-file", "", "PEM CA bundle pinning skvault")
	vaultCert := fs.String("vault-cert-file", "", "client certificate for skvault mTLS")
	vaultKey := fs.String("vault-key-file", "", "client key for skvault mTLS")
	vaultDomain := fs.String("vault-domain", "", "egress domain the leases are bound to, if any")
	skgateKeyFile := fs.String("skgate-key-file", "", "skgate decision public key: a hex Ed25519 public key, or a JSON key set with validity windows and revocation (rotation)")
	stdoutFile := fs.String("stdout-file", "", "write the command's stdout (exactly the bytes the receipt's stdout_digest covers, policy-truncated) to this new file (absolute, must not exist, outside workspace and artifact dir, mode 0600)")
	stderrFile := fs.String("stderr-file", "", "like --stdout-file for stderr (stderr_digest)")
	captureOutput := fs.Bool("capture-output", false, "capture raw stdout/stderr in receipt (defaults to false in production)")
	authzFile := fs.String("authorization", "", "production: the skgate execution authorization for this run (the admission decision alone is refused)")
	runID := fs.String("run-id", "", "production: the run id the authorization is bound to")
	attemptID := fs.String("attempt-id", "", "production: idempotency key of this attempt (default: random). Re-use it to retry the SAME attempt after a lost response or restart; another attempt needs another use")
	gateURL := fs.String("skgate-url", "", "production: skgate base URL; the authorization is consumed there before anything runs (https, or http to loopback)")
	tokenFile := fs.String("skgate-token-file", "", "file with the skgate runner bearer token (default: env SKRUN_SKGATE_TOKEN)")
	recheck := fs.Duration("recheck-interval", 30*time.Second, "production: re-check the decision at skgate this often while the run is in flight and abort it when it is revoked or cannot be confirmed (100ms..5m; 0 is refused in production)")
	pkgFile := fs.String("package", "", "production: the package archive (.tgz/.zip) the artifact directory was unpacked from; skrun verifies that unpacking it reproduces the directory digest the authorization binds (and its package_digest)")
	allowUnpinned := fs.Bool("allow-unpinned-executables", false, "production: run a command although the authorization pins no executable for it (the binary is then whatever PATH resolves to; refused by default)")
	prod := fs.Bool("production", false, "require production-grade isolation")
	kindFlag := fs.String("artifact-kind", policy.KindSkill, "what this run executes: skill or hook. The execution authorization (artifact_kind) and the package (skill.yaml kind) must both be of this kind; a skill authorization never runs a hook and a hook authorization never runs a skill")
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
	if !policy.ValidArtifactKind(*kindFlag) {
		return fmt.Errorf("--artifact-kind %q is unknown (want %s or %s)", *kindFlag, policy.KindSkill, policy.KindHook)
	}
	kindSet := false
	fs.Visit(func(f *flag.Flag) { kindSet = kindSet || f.Name == "artifact-kind" })
	if *evalMode && kindSet {
		return errors.New("--artifact-kind is not accepted with --evaluation: an evaluation run authorizes no execution of any kind (the Evaluation Authorization binds the artifact tree)")
	}
	outs := outputFiles{stdout: *stdoutFile, stderr: *stderrFile}
	if outs.requested() {
		if *evalMode {
			return errors.New("--stdout-file and --stderr-file are not supported with --evaluation")
		}
		if err := outs.prepare(*workspace, *art); err != nil {
			return err
		}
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
		signer  receipt.Signer
		tenant  string
		trace   string
		vault   *secret.SkvaultProvider
	)
	keyFlags := receiptKeyFlags{keyFile: *signKeyFile, transitAddr: *transitAddr, transitKey: *transitKey, transitMount: *transitMount, transitTokenFile: *transitTokenFile, ca: *transitCA}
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
		// Artifact kind: the kind skgate signed, the kind this run was asked for and the kind the package declares must be one and the same.
		if err := checkArtifactKind(*kindFlag, authz.Kind(), *art); err != nil {
			return fmt.Errorf("production mode authorization validation failed: %w", err)
		}
		if *kindFlag == policy.KindHook && *allowUnpinned {
			return errors.New("--allow-unpinned-executables is not accepted for a hook: a hook runs only the executable its authorization pins by digest")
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
		// Everything that can refuse the run is checked BEFORE the authorization is consumed.
		if err := checkRecheckInterval(*recheck); err != nil {
			return err
		}
		if signer, err = loadReceiptSigner(keyFlags, true); err != nil {
			return err
		}
		fmt.Printf("receipt key: %s (%s)\n", signer.KeyID(), signer.Custody())
		if tenant, err = receiptTenant(authz); err != nil {
			return err
		}
		if trace, err = resolveTraceParent(*traceParent); err != nil {
			return err
		}
		if err := verifyOptionalDecision(decisionFlags{file: *decisionFile, requireProduction: *requireProdGate, gateIDs: *gateIDs}, ks, authz, time.Now()); err != nil {
			return err
		}
		if vault, err = skvaultProvider(vaultFlags{url: *vaultURL, tokenFile: *vaultTokenFile, leasesFile: *vaultLeases, ca: *vaultCA, cert: *vaultCert, key: *vaultKey, domain: *vaultDomain}, pol, got, authz.RunID); err != nil {
			return err
		}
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
		if *transitAddr != "" || *decisionFile != "" || *requireProdGate || *gateIDs != "" || *vaultURL != "" || *vaultLeases != "" {
			return errors.New("--receipt-transit-*, --decision, --require-production-gate, --gate-id and --vault-* are only meaningful with --production")
		}
		if *pp == "" {
			return errors.New("--policy is required")
		}
		if pol, err = policy.Load(*pp); err != nil {
			return err
		}
		// Development has no authorization; the package must still be of the kind this run was asked for.
		if err := checkArtifactKind(*kindFlag, *kindFlag, *art); err != nil {
			return err
		}
	}
	if got != pol.ArtifactDigest {
		return fmt.Errorf("artifact digest mismatch: policy=%s actual=%s", pol.ArtifactDigest, got)
	}

	// Development runs keep the v1 receipt (optionally signed with a key file or, for compatibility, SKRUN_SIGNING_KEY).
	var privKey ed25519.PrivateKey
	if !*prod {
		if privKey, err = signerPrivateKey(keyFlags); err != nil {
			return err
		}
	}

	// Secrets: production redeems the skvault leases (after the consume, bound to the computed tree digest and run); development reads the ambient
	// SKRUN_SECRET_<name> variables. Either way they reach the sandbox only as files.
	var secrets map[string]string
	if *prod {
		if vault != nil {
			sctx, sc := context.WithTimeout(context.Background(), 30*time.Second)
			secrets, err = secret.Resolve(sctx, vault, pol.AllowedSecrets)
			sc()
			if err != nil {
				// The use is spent; nothing runs. The refusal is still recorded in a signed receipt.
				now := time.Now().UTC()
				rc := receipt.Receipt{ExecutionID: hex.EncodeToString(randomBytes(12)), PolicyDigest: pol.Digest(), StartedAt: now, FinishedAt: now, Result: "FAILED", ExitCode: -1,
					DeniedActions: []receipt.DeniedAction{{Type: "secret", Value: "skvault", Reason: "a secret lease could not be redeemed"}}}
				if b, werr := writeV2Receipt(*receiptPath, rc, v2Binding(authz, attempt, tenant, trace), signer); werr == nil {
					completeAtGate(client, authz, attempt, receipt.ResultDenied, b)
				}
				return fmt.Errorf("secrets: %w", err)
			}
		}
	} else {
		secrets = map[string]string{}
		for _, name := range pol.AllowedSecrets {
			if v, err := (secret.EnvSecretProvider{}).GetSecret(context.Background(), name); err == nil {
				secrets[name] = v
			}
		}
	}

	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	if *prod {
		stop := cancelOnSignal(ctx, cancel)
		defer stop()
	}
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
		CaptureOutput: *captureOutput || outs.requested(),
		SignKey:       privKey,
		Context:       ctx,
		Secrets:       secrets,
	}
	if *prod {
		req.Pin, req.AllowUnpinned = execPin, *allowUnpinned
		req.Binding = run.Binding{DecisionID: authz.DecisionID, AuthorizationID: authz.AuthorizationID, RunID: authz.RunID, AttemptID: attempt}
	}
	rc, runErr := run.Execute(req)
	cancel(nil)
	<-monitorDone
	// The output files are written before the receipt that digests them; a failure here never suppresses the receipt.
	var outErr error
	if outs.requested() && rc.Started {
		outErr = outs.write(rc.Stdout, rc.Stderr)
	}
	if *prod {
		// Production emits receipt v2 only: a DSSE envelope signed by the receipt key. Nothing unsigned is written.
		b, err := writeV2Receipt(*receiptPath, rc, v2Binding(authz, attempt, tenant, trace), signer)
		if err != nil {
			return fmt.Errorf("receipt not written: %w (run result: %s)", err, rc.Result)
		}
		fmt.Printf("receipt: %s\n", *receiptPath)
		// Post-run record at skgate: audit evidence that the consumed attempt finished and what it produced. The use was spent at Consume, so a
		// failure here is reported but does not change the outcome of the run.
		completeAtGate(client, authz, attempt, receipt.ToV2(rc, v2Binding(authz, attempt, tenant, trace)).Result, b)
		return errors.Join(runErr, outErr)
	}
	b, _ := json.MarshalIndent(rc, "", "  ")
	b = append(b, '\n')
	if err := os.WriteFile(*receiptPath, b, 0o600); err != nil {
		return err
	}
	fmt.Printf("receipt: %s\n", *receiptPath)
	return errors.Join(runErr, outErr)
}

// checkArtifactKind refuses a run in which the requested kind (--artifact-kind), the kind of the authorization and the kind the package directory
// declares are not all the same. Called before the authorization is consumed.
func checkArtifactKind(requested, authorized, artifactDir string) error {
	if authorized != requested {
		return fmt.Errorf("artifact kind mismatch: the authorization is for a %s, this run is a %s execution (--artifact-kind); an authorization of one kind never authorizes the other", authorized, requested)
	}
	declared, err := artifact.DeclaredKind(artifactDir)
	if err != nil {
		return err
	}
	if declared != requested {
		return fmt.Errorf("artifact kind mismatch: the package declares kind %s (skill.yaml), this run is a %s execution", declared, requested)
	}
	return nil
}

func v2Binding(a policy.AuthorizationPayloadV1, attempt, tenant, trace string) receipt.V2Binding {
	host, _ := os.Hostname()
	return receipt.V2Binding{PackageDigest: a.AdmissionDigest(), TreeDigest: a.ArtifactDigest, DecisionID: a.DecisionID, AuthorizationID: a.AuthorizationID,
		RunID: a.RunID, AttemptID: attempt, Environment: a.Environment, Tenant: tenant, TraceParent: trace, BinaryVersion: "skrun " + Version, HostID: host}
}

func completeAtGate(client *gate.Client, a policy.AuthorizationPayloadV1, attempt, result string, receiptBytes []byte) {
	sum := sha256.Sum256(receiptBytes)
	cctx, cc := context.WithTimeout(context.Background(), 10*time.Second)
	defer cc()
	if err := client.Complete(cctx, a.AuthorizationID, attempt, result, "sha256:"+hex.EncodeToString(sum[:])); err != nil {
		fmt.Fprintln(os.Stderr, "warning: receipt not recorded at skgate:", err)
	}
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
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

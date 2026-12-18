package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/domehahn/skrun/internal/gate"
	"github.com/domehahn/skrun/internal/policy"
	"github.com/domehahn/skrun/internal/receipt"
	"github.com/domehahn/skrun/internal/secret"
)

// Bounds of --recheck-interval in production. 0 (no in-flight re-check) and intervals so long that a revocation would effectively never stop a run
// are refused (finding 6, WP4). The upper bound keeps the exposure after a revocation at most a few minutes plus the request timeout.
const (
	minRecheckInterval = 100 * time.Millisecond
	maxRecheckInterval = 5 * time.Minute
)

// receiptKeyFlags are the receipt-signer key options (decision D8: a key file or OpenBao Transit; never an environment variable in production).
type receiptKeyFlags struct {
	keyFile                                                     string
	transitAddr, transitKey, transitMount, transitTokenFile, ca string
}

// loadReceiptSigner returns the receipt signer. In production a key is mandatory, SKRUN_SIGNING_KEY is refused, a key file must not be readable
// by group or others, and Transit's token comes from a file or SKRUN_TRANSIT_TOKEN. Outside production (development runs) the signer is optional
// and SKRUN_SIGNING_KEY is still read for compatibility. A nil signer means "unsigned" (development only).
func loadReceiptSigner(f receiptKeyFlags, production bool) (receipt.Signer, error) {
	envKey, envSet := os.LookupEnv("SKRUN_SIGNING_KEY")
	if production && envSet {
		return nil, errors.New("SKRUN_SIGNING_KEY is set: a production receipt key never comes from an environment variable (decision D8); use --sign-key-file or --receipt-transit-addr and unset it")
	}
	if f.keyFile != "" && f.transitAddr != "" {
		return nil, errors.New("--sign-key-file and --receipt-transit-addr are exclusive: one receipt key")
	}
	if f.transitAddr == "" && (f.transitKey != "" || f.transitMount != "" || f.transitTokenFile != "" || f.ca != "") {
		return nil, errors.New("--receipt-transit-* flags need --receipt-transit-addr")
	}
	switch {
	case f.transitAddr != "":
		token := os.Getenv("SKRUN_TRANSIT_TOKEN")
		if f.transitTokenFile != "" {
			t, err := secret.ReadTokenFile(f.transitTokenFile)
			if err != nil {
				return nil, fmt.Errorf("--receipt-transit-token-file: %w", err)
			}
			token = t
		}
		key := f.transitKey
		if key == "" {
			key = "skrun-receipt"
		}
		s, err := receipt.NewTransitSigner(receipt.TransitConfig{Addr: f.transitAddr, Mount: f.transitMount, Key: key, Token: token, CAFile: f.ca})
		if err != nil {
			return nil, fmt.Errorf("receipt key (Transit): %w", err)
		}
		return s, nil
	case f.keyFile != "":
		s, err := receipt.LoadKeyFile(f.keyFile, production)
		if err != nil {
			return nil, fmt.Errorf("--sign-key-file: %w", err)
		}
		return s, nil
	case production:
		return nil, errors.New("--production requires a receipt signing key: --sign-key-file <hex key file, mode 0600> or --receipt-transit-addr (OpenBao Transit); an unsigned production receipt is refused")
	case envSet && strings.TrimSpace(envKey) != "":
		priv, err := receipt.ParsePrivateKeyHex(envKey)
		if err != nil {
			return nil, err
		}
		return receipt.NewMemorySigner(priv), nil
	}
	return nil, nil
}

// signerPrivateKey returns the in-process key of a memory/file signer for the v1 (development) receipt.
func signerPrivateKey(f receiptKeyFlags) (ed25519.PrivateKey, error) {
	keyHex := ""
	if f.keyFile != "" {
		b, err := os.ReadFile(f.keyFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read --sign-key-file: %w", err)
		}
		keyHex = string(b)
	} else {
		keyHex = os.Getenv("SKRUN_SIGNING_KEY")
	}
	if strings.TrimSpace(keyHex) == "" {
		return nil, nil
	}
	return receipt.ParsePrivateKeyHex(keyHex)
}

// checkRecheckInterval refuses a production re-check interval that disables or practically disables the in-flight revocation check.
func checkRecheckInterval(d time.Duration) error {
	if d <= 0 {
		return errors.New("--recheck-interval 0 disables the in-flight revocation check: refused in production")
	}
	if d < minRecheckInterval || d > maxRecheckInterval {
		return fmt.Errorf("--recheck-interval %s is outside %s..%s in production", d, minRecheckInterval, maxRecheckInterval)
	}
	return nil
}

// resolveTraceParent propagates the W3C traceparent skrun received (--trace-parent, else TRACEPARENT) or starts a new trace.
func resolveTraceParent(flagValue string) (string, error) {
	tp := flagValue
	if tp == "" {
		tp = os.Getenv("TRACEPARENT")
	}
	if tp == "" {
		return receipt.NewTraceParent()
	}
	if !receipt.ValidTraceParent(tp) {
		return "", fmt.Errorf("trace parent %q is not a W3C traceparent (00-<32 hex>-<16 hex>-<2 hex>, non-zero ids)", tp)
	}
	return tp, nil
}

// receiptTenant is the tenant of a production receipt: the authorization's, "default" in a single-tenant deployment.
func receiptTenant(a policy.AuthorizationPayloadV1) (string, error) {
	t := a.Tenant
	if t == "" {
		t = "default"
	}
	if !receipt.ValidScope(t) || !receipt.ValidScope(a.Environment) {
		return "", fmt.Errorf("environment %q / tenant %q cannot be recorded in a v2 receipt (^[a-z0-9][a-z0-9._-]{0,62}$)", a.Environment, t)
	}
	return t, nil
}

// decisionFlags are the optional skgate decision checks (Decision Contract v1.1).
type decisionFlags struct {
	file              string
	requireProduction bool
	gateIDs           string
}

// verifyOptionalDecision verifies the admission decision the authorization derives from, when the operator hands it over. With
// --require-production-gate or --gate-id the decision must carry the v1.1 envelope and satisfy them; otherwise a v1-only decision is verified as v1.
func verifyOptionalDecision(f decisionFlags, ks policy.KeySet, a policy.AuthorizationPayloadV1, now time.Time) error {
	req := policy.GateRequirements{RequireProduction: f.requireProduction}
	for _, g := range strings.Split(f.gateIDs, ",") {
		if g = strings.TrimSpace(g); g != "" {
			req.GateIDs = append(req.GateIDs, g)
		}
	}
	if f.file == "" {
		if req.Any() {
			return errors.New("--require-production-gate and --gate-id need --decision (the skgate evaluate response carrying signed_decision_v1_1)")
		}
		return nil
	}
	doc, err := os.ReadFile(f.file)
	if err != nil {
		return fmt.Errorf("--decision: %w", err)
	}
	var d policy.DecisionPayloadV1
	switch {
	case policy.HasDecisionV11(doc):
		p, err := policy.VerifyDecisionV11(doc, ks, a.Environment, a.ArtifactDigest, now, req)
		if err != nil {
			return fmt.Errorf("--decision: %w", err)
		}
		d = p.DecisionPayloadV1
		fmt.Printf("decision v1.1: %s gate=%s production=%v key_custody=%s\n", p.DecisionID, p.GateID, p.Production, p.KeyCustody)
	case req.Any():
		return errors.New("--decision carries no Decision Contract v1.1 envelope (signed_decision_v1_1): the gate requirements cannot be checked")
	default:
		p, err := policy.VerifyDecisionV1(doc, ks, a.Environment, a.ArtifactDigest, now)
		if err != nil {
			return fmt.Errorf("--decision: %w", err)
		}
		d = p
	}
	return policy.BindDecisionToAuthorization(d, a)
}

// vaultFlags configure the skvault secret provider.
type vaultFlags struct {
	url, tokenFile, leasesFile, ca, cert, key, domain string
}

func (v vaultFlags) any() bool {
	return v.url != "" || v.tokenFile != "" || v.leasesFile != "" || v.ca != "" || v.cert != "" || v.key != "" || v.domain != ""
}

// skvaultProvider builds the production secret provider. A policy without allowed secrets needs none. With allowed secrets, skvault is the only
// source: no SKRUN_SECRET_* fallback. The runner token comes from a file or SKRUN_SKVAULT_TOKEN, the lease tokens from a 0600 file; both stay out
// of argv. The provider is bound to the tree digest skrun computed and the authorization's run.
func skvaultProvider(v vaultFlags, pol policy.Policy, treeDigest, runID string) (*secret.SkvaultProvider, error) {
	if len(pol.AllowedSecrets) == 0 {
		if v.any() {
			return nil, errors.New("--vault-* flags were given but the authorization allows no secrets")
		}
		return nil, nil
	}
	if v.url == "" || v.leasesFile == "" {
		return nil, fmt.Errorf("the authorization allows secrets %v: production delivers secrets only from skvault leases (--vault-url and --vault-leases-file; ambient SKRUN_SECRET_* is never used in production)", pol.AllowedSecrets)
	}
	token := os.Getenv("SKRUN_SKVAULT_TOKEN")
	if v.tokenFile != "" {
		t, err := secret.ReadTokenFile(v.tokenFile)
		if err != nil {
			return nil, fmt.Errorf("--vault-token-file: %w", err)
		}
		token = t
	}
	if token == "" {
		return nil, errors.New("skvault needs a runner token (--vault-token-file or SKRUN_SKVAULT_TOKEN)")
	}
	leases, err := secret.LoadLeases(v.leasesFile)
	if err != nil {
		return nil, fmt.Errorf("--vault-leases-file: %w", err)
	}
	for name := range leases {
		if !slices.Contains(pol.AllowedSecrets, name) {
			return nil, fmt.Errorf("--vault-leases-file holds a lease for %q, which the authorization does not allow", name)
		}
	}
	for _, name := range pol.AllowedSecrets {
		if leases[name] == "" {
			return nil, fmt.Errorf("no skvault lease for the allowed secret %q", name)
		}
	}
	hc, err := secret.SkvaultHTTPClient(v.ca, v.cert, v.key)
	if err != nil {
		return nil, fmt.Errorf("skvault TLS: %w", err)
	}
	return &secret.SkvaultProvider{BaseURL: v.url, Token: token, HTTP: hc, SkillDigest: treeDigest, RunID: runID, Domain: v.domain, Leases: leases}, nil
}

// cancelOnSignal stops a production run on SIGINT/SIGTERM with abort_reason "signal" (the receipt is still written and signed).
func cancelOnSignal(ctx context.Context, cancel context.CancelCauseFunc) func() {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		select {
		case s := <-ch:
			cancel(&gate.AbortError{Reason: receipt.AbortSignal, At: time.Now().UTC(), Msg: "run aborted: skrun received " + s.String()})
		case <-ctx.Done():
		case <-done:
		}
	}()
	return func() { signal.Stop(ch); close(done) }
}

// writeV2Receipt signs the v2 receipt and writes the DSSE envelope. Nothing unsigned is written.
func writeV2Receipt(path string, rc receipt.Receipt, b receipt.V2Binding, s receipt.Signer) ([]byte, error) {
	env, _, err := receipt.SignV2(receipt.ToV2(rc, b), s)
	if err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, '\n')
	if err := os.WriteFile(path, out, 0o600); err != nil {
		return nil, err
	}
	return out, nil
}

// trustedReceiptKeys reads --key (hex public key) or --key-file (hex key or JSON key set with validity windows and revocation).
func trustedReceiptKeys(keyHex, keyFile string) ([]receipt.VerifyKey, error) {
	switch {
	case keyHex != "" && keyFile != "":
		return nil, errors.New("--key and --key-file are exclusive")
	case keyHex != "":
		raw, err := hex.DecodeString(strings.TrimSpace(keyHex))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 public key hex string")
		}
		pub := ed25519.PublicKey(raw)
		return []receipt.VerifyKey{{KeyID: receipt.KeyIDOf(pub), Public: pub}}, nil
	case keyFile != "":
		ks, err := policy.LoadKeySet(keyFile)
		if err != nil {
			return nil, err
		}
		var out []receipt.VerifyKey
		for _, k := range ks.Entries() {
			out = append(out, receipt.VerifyKey{KeyID: k.KeyID, Public: k.Public, NotBefore: k.NotBefore, NotAfter: k.NotAfter, Revoked: k.Revoked})
		}
		return out, nil
	}
	return nil, errors.New("--key or --key-file is required")
}

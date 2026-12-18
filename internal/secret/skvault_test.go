package secret

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/domehahn/skrun/internal/fsperm/fspermtest"
)

const digest = "sha256:0dc5d8a2fb332ca98a49a9d5ec09d1bf0c87a6e85a9c9ebac74e35ffdb6f45c8"

// vaultStub speaks skvault's runner API (POST /v1/redeem, docs/API.md): single-use leases bound to digest and run, revocable.
type vaultStub struct {
	mu      sync.Mutex
	runner  string
	leases  map[string]*stubLease
	redeems int
}

type stubLease struct {
	value, digest, run, domain string
	uses                       int
	revoked                    bool
}

func (v *vaultStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v.mu.Lock()
	defer v.mu.Unlock()
	deny := func(code int, reason string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "lease denied", "reason": reason})
	}
	if r.Method != http.MethodPost || r.URL.Path != "/v1/redeem" || r.Header.Get("Authorization") != "Bearer "+v.runner {
		deny(http.StatusUnauthorized, "")
		return
	}
	var in struct{ Token, SkillDigest, RunID, Domain string }
	var raw map[string]string
	_ = json.NewDecoder(r.Body).Decode(&raw)
	in.Token, in.SkillDigest, in.RunID, in.Domain = raw["token"], raw["skill_digest"], raw["run_id"], raw["domain"]
	v.redeems++
	l, ok := v.leases[in.Token]
	switch {
	case !ok:
		deny(403, "unknown_token")
	case l.revoked:
		deny(403, "revoked")
	case l.digest != in.SkillDigest:
		deny(403, "digest_mismatch")
	case l.run != in.RunID:
		deny(403, "run_mismatch")
	case l.domain != "" && l.domain != in.Domain:
		deny(403, "domain_not_allowed")
	case l.uses < 1:
		deny(403, "uses_exhausted")
	default:
		l.uses--
		_ = json.NewEncoder(w).Encode(map[string]any{"lease_id": "l1", "secret_name": "X", "value_b64": base64.StdEncoding.EncodeToString([]byte(l.value)), "remaining_uses": l.uses})
	}
}

func newStub(t *testing.T) (*vaultStub, *httptest.Server, string) {
	t.Helper()
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	secret := "value-" + hex.EncodeToString(b)
	v := &vaultStub{runner: "runner-token-" + hex.EncodeToString(b[:4]), leases: map[string]*stubLease{
		"skv_good":    {value: secret, digest: digest, run: "run-1", uses: 1},
		"skv_revoked": {value: secret, digest: digest, run: "run-1", uses: 1, revoked: true},
	}}
	srv := httptest.NewServer(v)
	t.Cleanup(srv.Close)
	return v, srv, secret
}

func provider(srv *httptest.Server, v *vaultStub, leases map[string]string) *SkvaultProvider {
	return &SkvaultProvider{BaseURL: srv.URL, Token: v.runner, HTTP: srv.Client(), SkillDigest: digest, RunID: "run-1", Leases: leases}
}

func TestSkvaultProviderRedeemsALease(t *testing.T) {
	v, srv, secret := newStub(t)
	p := provider(srv, v, map[string]string{"API_TOKEN": "skv_good"})
	got, err := Resolve(context.Background(), p, []string{"API_TOKEN"})
	if err != nil || got["API_TOKEN"] != secret {
		t.Fatalf("%v %v", got, err)
	}
	// single use: the second redeem is refused
	if _, err := p.GetSecret(context.Background(), "API_TOKEN"); err == nil || !strings.Contains(err.Error(), "uses_exhausted") {
		t.Fatalf("a spent lease yielded a secret: %v", err)
	}
}

// A revoked lease yields no secret, and the error carries no value (fail closed, no fallback).
func TestSkvaultRevokedLeaseYieldsNoSecret(t *testing.T) {
	v, srv, secret := newStub(t)
	t.Setenv("SKRUN_SECRET_API_TOKEN", secret) // an ambient value must not be used as a fallback
	p := provider(srv, v, map[string]string{"API_TOKEN": "skv_revoked"})
	got, err := Resolve(context.Background(), p, []string{"API_TOKEN"})
	var se *SkvaultError
	if err == nil || got != nil || !errors.As(err, &se) || se.Reason != "revoked" || se.Status != 403 || se.Retryable() {
		t.Fatalf("revoked lease: got=%v err=%v", got, err)
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "skv_revoked") {
		t.Fatalf("the error leaks a value or token: %v", err)
	}
}

func TestSkvaultProviderRefusals(t *testing.T) {
	v, srv, _ := newStub(t)
	ctx := context.Background()
	// no lease for the name: no request at all
	if _, err := provider(srv, v, map[string]string{}).GetSecret(ctx, "API_TOKEN"); err == nil || v.redeems != 0 {
		t.Fatalf("secret without a lease: %v", err)
	}
	// another tree digest
	p := provider(srv, v, map[string]string{"API_TOKEN": "skv_good"})
	p.SkillDigest = "sha256:" + strings.Repeat("1", 64)
	if _, err := p.GetSecret(ctx, "API_TOKEN"); err == nil || !strings.Contains(err.Error(), "digest_mismatch") {
		t.Fatalf("digest mismatch: %v", err)
	}
	// unbound provider
	p = provider(srv, v, map[string]string{"API_TOKEN": "skv_good"})
	p.RunID = ""
	if _, err := p.GetSecret(ctx, "API_TOKEN"); err == nil {
		t.Fatal("an unbound provider redeemed")
	}
	// bearer token over plain http to a non-loopback host
	p = &SkvaultProvider{BaseURL: "http://vault.example.com", Token: "t", SkillDigest: digest, RunID: "run-1", Leases: map[string]string{"A": "x"}}
	if _, err := p.GetSecret(ctx, "A"); err == nil || !strings.Contains(err.Error(), "plain http") {
		t.Fatalf("plain http: %v", err)
	}
	// unreachable skvault
	srv.Close()
	p = provider(srv, v, map[string]string{"API_TOKEN": "skv_good"})
	if _, err := p.GetSecret(ctx, "API_TOKEN"); err == nil {
		t.Fatal("unreachable skvault yielded a secret")
	}
}

func TestLoadLeasesAndTokenFilePermissions(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "leases.json")
	_ = os.WriteFile(f, []byte(`{"leases":{"API_TOKEN":"skv_x"}}`), 0o600)
	if m, err := LoadLeases(f); err != nil || m["API_TOKEN"] != "skv_x" {
		t.Fatalf("%v %v", m, err)
	}
	_ = os.WriteFile(f, []byte(`{"API_TOKEN":"skv_y"}`), 0o600)
	if m, err := LoadLeases(f); err != nil || m["API_TOKEN"] != "skv_y" {
		t.Fatalf("%v %v", m, err)
	}
	fspermtest.ExposeToOthers(t, f) // mode 0644 on Unix, an Everyone-read ACE on Windows: refused on both
	if _, err := LoadLeases(f); err == nil {
		t.Fatal("a world-readable lease file was accepted")
	}
	tf := filepath.Join(d, "tok")
	_ = os.WriteFile(tf, []byte("tok\n"), 0o600)
	fspermtest.ExposeToOthers(t, tf)
	if _, err := ReadTokenFile(tf); err == nil {
		t.Fatal("a group-readable token file was accepted")
	}
	fspermtest.MakeOwnerOnly(t, tf)
	if tok, err := ReadTokenFile(tf); err != nil || tok != "tok" {
		t.Fatalf("%q %v", tok, err)
	}
}

package secret

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"
)

// SkvaultProvider is the skvault secret provider (skvault docs/SKRUN_PROVIDER.md, pkg/client.Provider): one run, one tree digest, one
// single-use lease token per secret name. It speaks skvault's runner API (POST /v1/redeem) itself instead of importing skvault, because the
// repositories share contracts, not code. It never reads the process environment and has no fallback: a secret without a lease, a revoked,
// expired or exhausted lease, a digest/run/domain mismatch, or skvault being unreachable is an error, and the run does not start.
type SkvaultProvider struct {
	BaseURL     string
	Token       string       // runner principal token (role runner only)
	HTTP        *http.Client // see SkvaultHTTPClient; default: system roots, no redirects
	SkillDigest string       // the tree digest skrun COMPUTED for the snapshot it executes (never the one in the authorization)
	RunID       string       // run id of the execution authorization
	Domain      string       // egress domain the leases are bound to, if any
	Leases      map[string]string
}

// SkvaultError is a non-2xx answer. It carries the server's short message and reason code, never a token or a secret.
type SkvaultError struct {
	Status int
	Msg    string
	Reason string
}

func (e *SkvaultError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("skvault: HTTP %d: %s (%s)", e.Status, e.Msg, e.Reason)
	}
	return fmt.Sprintf("skvault: HTTP %d: %s", e.Status, e.Msg)
}

// Retryable reports whether the denial may change on retry (503: no use was consumed). A 403 (revoked, uses_exhausted, digest_mismatch, ...) never will.
func (e *SkvaultError) Retryable() bool { return e.Status == http.StatusServiceUnavailable }

// SkvaultHTTPClient builds the client: TLS 1.2+, optional pinned CA and client certificate, no redirects (a redirect could carry the token away).
func SkvaultHTTPClient(caFile, certFile, keyFile string) (*http.Client, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("skvault: no certificates in the CA file")
		}
		cfg.RootCAs = pool
	}
	if certFile != "" || keyFile != "" {
		c, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{c}
	}
	return &http.Client{
		Timeout:       15 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: cfg},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// GetSecret redeems the lease for name (one use).
func (p *SkvaultProvider) GetSecret(ctx context.Context, name string) (string, error) {
	tok, ok := p.Leases[name]
	if !ok || tok == "" {
		return "", fmt.Errorf("skvault: no lease for secret %q", name)
	}
	if p.SkillDigest == "" || p.RunID == "" {
		return "", errors.New("skvault: the provider is not bound to a tree digest and run")
	}
	u, err := url.Parse(p.BaseURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return "", errors.New("skvault: invalid base URL")
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return "", errors.New("skvault: refusing to send a bearer token over plain http to a non-loopback host")
	}
	body, _ := json.Marshal(map[string]string{"token": tok, "skill_digest": p.SkillDigest, "run_id": p.RunID, "domain": p.Domain})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.JoinPath("/v1/redeem").String(), bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Content-Type", "application/json")
	hc := p.HTTP
	if hc == nil {
		if hc, err = SkvaultHTTPClient("", "", ""); err != nil {
			return "", err
		}
	}
	resp, err := hc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL is not secret, but keep the message short
		}
		return "", fmt.Errorf("skvault: secret %q: request failed: %v", name, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", fmt.Errorf("skvault: secret %q: %v", name, err)
	}
	if resp.StatusCode != http.StatusOK {
		var e struct{ Error, Reason string }
		_ = json.Unmarshal(raw, &e)
		return "", fmt.Errorf("skvault: secret %q: %w", name, &SkvaultError{Status: resp.StatusCode, Msg: e.Error, Reason: e.Reason})
	}
	var out struct {
		ValueB64 string `json:"value_b64"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.ValueB64 == "" {
		return "", fmt.Errorf("skvault: secret %q: malformed answer", name)
	}
	v, err := base64.StdEncoding.Strict().DecodeString(out.ValueB64)
	if err != nil {
		return "", fmt.Errorf("skvault: secret %q: malformed answer", name)
	}
	return string(v), nil
}

// LoadLeases reads the lease tokens the orchestrator handed over for this run: a JSON object {"<SECRET_NAME>": "<lease token>"} (or
// {"leases": {...}}) in a file only its owner may read. Tokens are never passed in argv or the sandbox environment.
func LoadLeases(path string) (map[string]string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("lease file %s has mode %v: group/other access is refused (chmod 600)", path, st.Mode().Perm())
	}
	if !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return nil, errors.New("lease file must be a regular file of at most 1 MiB")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var wrapped struct {
		Leases map[string]string `json:"leases"`
	}
	if json.Unmarshal(b, &wrapped) == nil && wrapped.Leases != nil {
		return wrapped.Leases, nil
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, errors.New("lease file must be a JSON object of secret name to lease token")
	}
	return m, nil
}

// ReadTokenFile reads a bearer token from a file only its owner may read.
func ReadTokenFile(path string) (string, error) {
	st, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("token file %s has mode %v: group/other access is refused (chmod 600)", path, st.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", fmt.Errorf("token file %s is empty", path)
	}
	return tok, nil
}

// Resolve fetches every named secret through p, all or nothing. On any error nothing is returned.
func Resolve(ctx context.Context, p Provider, names []string) (map[string]string, error) {
	out := make(map[string]string, len(names))
	for _, n := range names {
		v, err := p.GetSecret(ctx, n)
		if err != nil {
			return nil, err
		}
		out[n] = v
	}
	return out, nil
}

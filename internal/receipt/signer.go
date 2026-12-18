package receipt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/domehahn/skrun/internal/fsperm"
)

// Key custody of a receipt signer (decision D8: production keys come from a key file or OpenBao Transit, never from an environment variable).
const (
	CustodyFile    = "file"
	CustodyTransit = "openbao-transit"
	CustodyMemory  = "memory"
)

// Signer signs receipt-v2 PAE bytes with an Ed25519 key of purpose receipt-signer.
type Signer interface {
	// KeyID is "sha256:" + hex(sha256(raw public key)), skgate's key id convention; it is the DSSE keyid and the receipt's key_id.
	KeyID() string
	Public() ed25519.PublicKey
	SignMessage(msg []byte) ([]byte, error)
	Custody() string
}

// KeyIDOf is the key id of a public key.
func KeyIDOf(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

type keySigner struct {
	priv    ed25519.PrivateKey
	custody string
}

func (k keySigner) KeyID() string             { return KeyIDOf(k.Public()) }
func (k keySigner) Public() ed25519.PublicKey { return k.priv.Public().(ed25519.PublicKey) }
func (k keySigner) Custody() string           { return k.custody }
func (k keySigner) SignMessage(msg []byte) ([]byte, error) {
	return ed25519.Sign(k.priv, msg), nil
}

// NewMemorySigner wraps an in-process key (tests, tooling).
func NewMemorySigner(priv ed25519.PrivateKey) Signer {
	return keySigner{priv: priv, custody: CustodyMemory}
}

// ParsePrivateKeyHex reads a hex Ed25519 private key (64 bytes) or seed (32 bytes).
func ParsePrivateKeyHex(s string) (ed25519.PrivateKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(s))
	switch {
	case err != nil:
		return nil, errors.New("invalid signing key: must be a hex-encoded Ed25519 private key (64 bytes) or seed (32 bytes)")
	case len(raw) == ed25519.PrivateKeySize:
		priv := ed25519.PrivateKey(raw)
		if !bytes.Equal(ed25519.NewKeyFromSeed(raw[:32]), priv) {
			return nil, errors.New("invalid signing key: the public half does not belong to the seed")
		}
		return priv, nil
	case len(raw) == ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	}
	return nil, errors.New("invalid signing key: must be a hex-encoded Ed25519 private key (64 bytes) or seed (32 bytes)")
}

// LoadKeyFile reads a receipt key file. With strictPerms (production) a file that group or others may read or write is refused, like skgate's
// --decision-key-file.
func LoadKeyFile(path string, strictPerms bool) (Signer, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if strictPerms {
		if err := fsperm.CheckOwnerOnly(path); err != nil {
			return nil, fmt.Errorf("receipt key file %s: %v: group/other access is refused in production (chmod 600; on Windows an owner-only DACL)", path, err)
		}
	}
	if !st.Mode().IsRegular() || st.Size() > 4096 {
		return nil, errors.New("receipt key file must be a small regular file")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	priv, err := ParsePrivateKeyHex(string(b))
	if err != nil {
		return nil, err
	}
	return keySigner{priv: priv, custody: CustodyFile}, nil
}

// TransitSigner keeps the receipt key in OpenBao (or Vault) Transit: the private key never exists in the skrun process (decision D8). It speaks
// the same two calls as skil's TransitSigner and skgate's TransitKeySigner (skgate internal/contract/transit.go):
//
//	GET  {Addr}/v1/{Mount}/keys/{Key}   -> {"data":{"type":"ed25519","keys":{"<version>":{"public_key":"<base64>"}},"latest_version":N}}
//	POST {Addr}/v1/{Mount}/sign/{Key}   {"input":"<base64 message>","key_version":N} -> {"data":{"signature":"vault:v<N>:<base64>"}}
//
// The token travels in X-Vault-Token. Plain http is accepted only to a loopback address; redirects are never followed. The key version is
// pinned at construction and named in every sign request; an answer for another version, a signature that does not verify under the pinned public
// key, a non-200 answer, an oversized or malformed answer is a refusal (never a retry with another key).
type TransitSigner struct {
	addr, mount, key, token string
	client                  *http.Client
	version                 int
	pub                     ed25519.PublicKey
}

// TransitConfig names the Transit key. Token is the OpenBao token (from a token file or SKRUN_TRANSIT_TOKEN, never a command-line argument).
type TransitConfig struct {
	Addr   string
	Mount  string // default "transit"
	Key    string
	Token  string
	CAFile string       // optional PEM bundle pinning the service's CA
	Client *http.Client // default: 10 s timeout, no redirects
}

const maxTransitAnswer = 1 << 20

// NewTransitSigner fetches the key's metadata, requires an ed25519 key, and pins its latest version and public key.
func NewTransitSigner(c TransitConfig) (*TransitSigner, error) {
	u, err := url.Parse(strings.TrimRight(c.Addr, "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHost(u.Hostname()))) {
		return nil, errors.New("transit: the key custody service must be reached over https (plain http only to a loopback address)")
	}
	if u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("transit: the address must not carry credentials, a query or a fragment")
	}
	if c.Mount == "" {
		c.Mount = "transit"
	}
	for what, v := range map[string]string{"mount": c.Mount, "key": c.Key} {
		if v == "" || strings.ContainsAny(v, "/?#%\\ ") || v == "." || v == ".." {
			return nil, fmt.Errorf("transit: invalid %s name %q", what, v)
		}
	}
	if strings.TrimSpace(c.Token) == "" {
		return nil, errors.New("transit: a token is required (--receipt-transit-token-file or SKRUN_TRANSIT_TOKEN)")
	}
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
		if c.CAFile != "" {
			pem, err := os.ReadFile(c.CAFile)
			if err != nil {
				return nil, fmt.Errorf("transit: CA file: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("transit: no certificate in the CA file")
			}
			client.Transport = &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}
		}
	}
	cc := *client
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t := &TransitSigner{addr: u.String(), mount: c.Mount, key: c.Key, token: strings.TrimSpace(c.Token), client: &cc}
	req, err := http.NewRequest(http.MethodGet, t.endpoint("keys"), nil)
	if err != nil {
		return nil, err
	}
	var out struct {
		Data struct {
			Type          string                     `json:"type"`
			Keys          map[string]json.RawMessage `json:"keys"`
			LatestVersion int                        `json:"latest_version"`
		} `json:"data"`
	}
	if err := t.do(req, &out); err != nil {
		return nil, err
	}
	if out.Data.Type != "ed25519" {
		return nil, fmt.Errorf("transit: key %q has type %q, the receipt key must be ed25519", c.Key, out.Data.Type)
	}
	if out.Data.LatestVersion < 1 {
		return nil, errors.New("transit: the service reported no key version")
	}
	raw, ok := out.Data.Keys[strconv.Itoa(out.Data.LatestVersion)]
	if !ok {
		return nil, errors.New("transit: the service reported no key for its latest version")
	}
	var k struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, errors.New("transit: malformed key entry")
	}
	pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("transit: the service reported a malformed public key")
	}
	t.pub, t.version = ed25519.PublicKey(pub), out.Data.LatestVersion
	return t, nil
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func (t *TransitSigner) endpoint(op string) string {
	return t.addr + "/v1/" + url.PathEscape(t.mount) + "/" + op + "/" + url.PathEscape(t.key)
}

func (t *TransitSigner) do(req *http.Request, out any) error {
	req.Header.Set("X-Vault-Token", t.token)
	resp, err := t.client.Do(req)
	if err != nil {
		return fmt.Errorf("transit: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxTransitAnswer+1))
	if err != nil {
		return fmt.Errorf("transit: %w", err)
	}
	if len(b) > maxTransitAnswer {
		return errors.New("transit: answer too large")
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("transit: key custody service answered %s", resp.Status) // the error body is not echoed
	}
	if err := json.Unmarshal(b, out); err != nil {
		return errors.New("transit: malformed answer")
	}
	return nil
}

func (t *TransitSigner) KeyID() string             { return KeyIDOf(t.pub) }
func (t *TransitSigner) Public() ed25519.PublicKey { return t.pub }
func (t *TransitSigner) Custody() string           { return CustodyTransit }

// Version is the pinned Transit key version.
func (t *TransitSigner) Version() int { return t.version }

// SignMessage asks Transit to sign msg with the pinned key version and verifies the answer locally.
func (t *TransitSigner) SignMessage(msg []byte) ([]byte, error) {
	body, _ := json.Marshal(map[string]any{"input": base64.StdEncoding.EncodeToString(msg), "key_version": t.version})
	req, err := http.NewRequest(http.MethodPost, t.endpoint("sign"), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	if err := t.do(req, &out); err != nil {
		return nil, err
	}
	parts := strings.SplitN(out.Data.Signature, ":", 3)
	if len(parts) != 3 || parts[0] != "vault" {
		return nil, errors.New("transit: malformed signature")
	}
	if parts[1] != "v"+strconv.Itoa(t.version) {
		return nil, fmt.Errorf("transit: signature made with key version %s, the pinned version is v%d", parts[1], t.version)
	}
	sig, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(t.pub, msg, sig) {
		return nil, errors.New("transit: the signature does not verify under the pinned public key")
	}
	return sig, nil
}

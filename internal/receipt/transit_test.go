package receipt

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// transitStub is a loopback OpenBao Transit with one ed25519 key (the two calls of the skil/skgate TransitSigner contract).
type transitStub struct {
	priv            ed25519.PrivateKey
	token           string
	version         int
	keyType         string
	answerVersion   int  // version named in sign answers (0: the requested one)
	corrupt         bool // return a signature that does not verify
	signs, keyReads atomic.Int32
}

func (s *transitStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Vault-Token") != s.token {
		http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/skrun-receipt":
		s.keyReads.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": s.keyType, "latest_version": s.version,
			"keys": map[string]any{strconv.Itoa(s.version): map[string]string{"public_key": base64.StdEncoding.EncodeToString(s.priv.Public().(ed25519.PublicKey))}}}})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/transit/sign/skrun-receipt":
		s.signs.Add(1)
		var in struct {
			Input      string `json:"input"`
			KeyVersion int    `json:"key_version"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.KeyVersion != s.version {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		msg, _ := base64.StdEncoding.DecodeString(in.Input)
		sig := ed25519.Sign(s.priv, msg)
		if s.corrupt {
			sig[0] ^= 0xff
		}
		v := in.KeyVersion
		if s.answerVersion != 0 {
			v = s.answerVersion
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"signature": "vault:v" + strconv.Itoa(v) + ":" + base64.StdEncoding.EncodeToString(sig)}})
	default:
		http.NotFound(w, r)
	}
}

func newTransit(t *testing.T) (*transitStub, *httptest.Server) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	tok := make([]byte, 8)
	_, _ = rand.Read(tok)
	st := &transitStub{priv: priv, token: base64.RawURLEncoding.EncodeToString(tok), version: 3, keyType: "ed25519"}
	srv := httptest.NewServer(st)
	t.Cleanup(srv.Close)
	return st, srv
}

func TestTransitSignerSignsReceiptV2(t *testing.T) {
	st, srv := newTransit(t)
	s, err := NewTransitSigner(TransitConfig{Addr: srv.URL, Key: "skrun-receipt", Token: st.token})
	if err != nil {
		t.Fatal(err)
	}
	pub := st.priv.Public().(ed25519.PublicKey)
	if s.Version() != 3 || s.KeyID() != KeyIDOf(pub) || s.Custody() != CustodyTransit {
		t.Fatalf("version %d keyid %s", s.Version(), s.KeyID())
	}
	env, _, err := SignV2(sampleV2(t), s)
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := json.Marshal(env)
	if _, err := VerifyV2(doc, trusted(pub)); err != nil {
		t.Fatal(err)
	}
	if st.signs.Load() != 1 {
		t.Fatalf("signs=%d", st.signs.Load())
	}
}

func TestTransitSignerRefusals(t *testing.T) {
	st, srv := newTransit(t)
	cfg := TransitConfig{Addr: srv.URL, Key: "skrun-receipt", Token: st.token}
	for name, c := range map[string]TransitConfig{
		"no token":              {Addr: srv.URL, Key: "skrun-receipt"},
		"wrong token":           {Addr: srv.URL, Key: "skrun-receipt", Token: "nope"},
		"plain http, not local": {Addr: "http://bao.example.com:8200", Key: "skrun-receipt", Token: "t"},
		"credentials in URL":    {Addr: strings.Replace(srv.URL, "http://", "http://u:p@", 1), Key: "skrun-receipt", Token: st.token},
		"key name traversal":    {Addr: srv.URL, Key: "../sys", Token: st.token},
		"unknown key":           {Addr: srv.URL, Key: "other", Token: st.token},
	} {
		if _, err := NewTransitSigner(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	st.keyType = "rsa-2048"
	if _, err := NewTransitSigner(cfg); err == nil {
		t.Error("a non-ed25519 Transit key was accepted")
	}
	st.keyType = "ed25519"
	s, err := NewTransitSigner(cfg)
	if err != nil {
		t.Fatal(err)
	}
	st.answerVersion = 4 // rotated behind our back
	if _, _, err := SignV2(sampleV2(t), s); err == nil || !strings.Contains(err.Error(), "pinned version") {
		t.Errorf("an answer for another key version was accepted: %v", err)
	}
	st.answerVersion, st.corrupt = 0, true
	if _, _, err := SignV2(sampleV2(t), s); err == nil {
		t.Error("a signature that does not verify was accepted")
	}
	st.corrupt = false
	srv.Close()
	if _, _, err := SignV2(sampleV2(t), s); err == nil {
		t.Error("signed with Transit unreachable")
	}
}

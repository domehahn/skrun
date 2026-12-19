package gate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/domehahn/skrun/internal/policy"
)

const dig = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

var tnow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

type keypair struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newKey(t *testing.T) keypair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return keypair{pub, priv}
}

func pae(typ string, payload []byte) []byte {
	return append([]byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(typ), typ, len(payload))), payload...)
}

func signEnv(k keypair, typ string, payload map[string]any) map[string]any {
	raw, _ := json.Marshal(payload)
	sig := ed25519.Sign(k.priv, pae(typ, raw))
	return map[string]any{"payloadType": typ, "payload": base64.StdEncoding.EncodeToString(raw),
		"signatures": []map[string]string{{"keyid": policy.KeyIDOf(k.pub), "sig": base64.StdEncoding.EncodeToString(sig)}}}
}

var authz = policy.AuthorizationPayloadV1{AuthorizationID: "auth-1", DecisionID: "dec-1", RunID: "run-1", ArtifactDigest: dig, Environment: "production", MaxUses: 1}

func consumptionPayload(k keypair, attempt string, mut func(map[string]any)) map[string]any {
	p := map[string]any{"schema_version": policy.ConsumptionSchemaV1, "authorization_id": "auth-1", "decision_id": "dec-1", "run_id": "run-1", "attempt_id": attempt,
		"artifact_digest": dig, "environment": "production", "use_number": 1, "max_uses": 1, "replay": false,
		"consumed_at": tnow.Format(time.RFC3339), "issued_at": tnow.Format(time.RFC3339), "issued_by": "skgate", "key_id": policy.KeyIDOf(k.pub)}
	if mut != nil {
		mut(p)
	}
	return p
}

func client(url string, k keypair) *Client {
	return &Client{BaseURL: url, Token: "tok", Keys: policy.SingleKey(k.pub), Now: func() time.Time { return tnow }, Backoff: time.Millisecond}
}

func TestConsumeVerifiesTheSignedProof(t *testing.T) {
	k, other := newKey(t), newKey(t)
	var gotAuth, gotBody atomic.Value
	handler := func(sign keypair, mut func(map[string]any)) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotAuth.Store(r.Header.Get("Authorization"))
			gotBody.Store(body)
			if r.URL.Path != "/api/v1/execution-authorizations/auth-1/consume" {
				w.WriteHeader(404)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"signed_consumption": signEnv(sign, policy.ConsumptionPayloadType, consumptionPayload(k, body["attempt_id"], mut))})
		}))
	}
	good := handler(k, nil)
	defer good.Close()
	c, err := client(good.URL, k).Consume(context.Background(), authz, "attempt-0000000000000001")
	if err != nil || c.UseNumber != 1 || c.Replay {
		t.Fatalf("%v %+v", err, c)
	}
	if gotAuth.Load() != "Bearer tok" {
		t.Fatalf("authorization header: %v", gotAuth.Load())
	}
	if b := gotBody.Load().(map[string]string); b["run_id"] != "run-1" || b["artifact_digest"] != dig || b["environment"] != "production" || b["attempt_id"] != "attempt-0000000000000001" {
		t.Fatalf("body: %v", b)
	}
	forgeries := map[string]*httptest.Server{
		"signed by another key": handler(other, nil),
		"another run":           handler(k, func(p map[string]any) { p["run_id"] = "run-2" }),
		"another authorization": handler(k, func(p map[string]any) { p["authorization_id"] = "auth-2" }),
		"another artifact":      handler(k, func(p map[string]any) { p["artifact_digest"] = "sha256:" + strings.Repeat("b", 64) }),
		"another environment":   handler(k, func(p map[string]any) { p["environment"] = "staging" }),
		"another attempt":       handler(k, func(p map[string]any) { p["attempt_id"] = "attempt-9999999999999999" }),
		"use number beyond max": handler(k, func(p map[string]any) { p["use_number"] = 2 }),
		"use number zero":       handler(k, func(p map[string]any) { p["use_number"] = 0 }),
		"stale proof":           handler(k, func(p map[string]any) { p["issued_at"] = tnow.Add(-time.Hour).Format(time.RFC3339) }),
		"proof from the future": handler(k, func(p map[string]any) { p["issued_at"] = tnow.Add(time.Hour).Format(time.RFC3339) }),
		"wrong schema":          handler(k, func(p map[string]any) { p["schema_version"] = "x" }),
		"max uses differ":       handler(k, func(p map[string]any) { p["max_uses"] = 5 }),
	}
	for name, srv := range forgeries {
		if _, err := client(srv.URL, k).Consume(context.Background(), authz, "attempt-0000000000000001"); err == nil {
			t.Errorf("%s: accepted", name)
		}
		srv.Close()
	}
	// a 200 with an unsigned body is not a consumption
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"use_number":1,"replay":false}`))
	}))
	defer plain.Close()
	if _, err := client(plain.URL, k).Consume(context.Background(), authz, "attempt-0000000000000001"); err == nil {
		t.Error("an unsigned 200 was accepted as consumption")
	}
}

func TestConsumeRetriesTheSameAttemptOnTransientFailure(t *testing.T) {
	k := newKey(t)
	var calls atomic.Int32
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		seen[body["attempt_id"]] = true
		if calls.Add(1) < 3 {
			w.WriteHeader(503)
			_, _ = w.Write([]byte(`{"error":{"code":"SKGATE-CONSUME-UNAVAILABLE","message":"store down"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"signed_consumption": signEnv(k, policy.ConsumptionPayloadType, consumptionPayload(k, body["attempt_id"], func(p map[string]any) { p["replay"] = true }))})
	}))
	defer srv.Close()
	c, err := client(srv.URL, k).Consume(context.Background(), authz, "attempt-0000000000000001")
	if err != nil || !c.Replay || calls.Load() != 3 || len(seen) != 1 {
		t.Fatalf("err=%v calls=%d attempts seen=%v", err, calls.Load(), seen)
	}
}

func TestConsumeFailsClosed(t *testing.T) {
	k := newKey(t)
	var calls atomic.Int32
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(503) }))
	defer down.Close()
	if _, err := client(down.URL, k).Consume(context.Background(), authz, "attempt-0000000000000001"); err == nil || calls.Load() != 3 {
		t.Fatalf("skgate down: err=%v calls=%d (want 3 attempts then refusal)", err, calls.Load())
	}
	// definitive refusals are not retried
	for _, code := range []int{400, 401, 403, 404, 409, 410} {
		calls.Store(0)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"error":{"code":"SKGATE-AUTHORIZATION-CONSUMED","message":"spent"}}`))
		}))
		_, err := client(srv.URL, k).Consume(context.Background(), authz, "attempt-0000000000000001")
		var ref *RefusedError
		if err == nil || !asRefused(err, &ref) || ref.Status != code || calls.Load() != 1 {
			t.Errorf("HTTP %d: err=%v calls=%d", code, err, calls.Load())
		}
		srv.Close()
	}
	if _, err := client("http://127.0.0.1:1", k).Consume(context.Background(), authz, "attempt-0000000000000001"); err == nil {
		t.Error("unreachable skgate accepted")
	}
	// transport hygiene: the bearer token only to https or loopback, and only with a token and keys
	if _, err := client("http://203.0.113.9:8081", k).Consume(context.Background(), authz, "a"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("plain http to a remote host: %v", err)
	}
	nt := client(down.URL, k)
	nt.Token = ""
	if _, err := nt.Consume(context.Background(), authz, "a"); err == nil {
		t.Error("no token accepted")
	}
	nk := client(down.URL, k)
	nk.Keys = policy.KeySet{}
	if _, err := nk.Consume(context.Background(), authz, "a"); err == nil {
		t.Error("no keys accepted")
	}
}

func asRefused(err error, target **RefusedError) bool {
	for e := err; e != nil; {
		if r, ok := e.(*RefusedError); ok {
			*target = r
			return true
		}
		u, ok := e.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		e = u.Unwrap()
	}
	return false
}

func statusServer(k keypair, mut func(p map[string]any, nonce string), code int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := r.URL.Query().Get("nonce")
		p := map[string]any{"schema_version": policy.StatusSchemaV1, "decision_id": "dec-1", "status": "valid", "valid": true, "artifact_digest": dig, "environment": "production",
			"nonce": nonce, "issued_at": tnow.Format(time.RFC3339), "expires_at": tnow.Add(30 * time.Second).Format(time.RFC3339), "issued_by": "skgate", "key_id": policy.KeyIDOf(k.pub)}
		if mut != nil {
			mut(p, nonce)
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"signed_status": signEnv(k, policy.StatusPayloadType, p)})
	}))
}

func TestStatusIsSignedBoundAndFresh(t *testing.T) {
	k, other := newKey(t), newKey(t)
	ok := statusServer(k, nil, 200)
	defer ok.Close()
	if st, err := client(ok.URL, k).Status(context.Background(), "dec-1", dig, "production"); err != nil || !st.Valid || st.Status != "valid" {
		t.Fatalf("%v %+v", err, st)
	}
	revoked := statusServer(k, func(p map[string]any, _ string) { p["status"], p["valid"] = "revoked", false }, 200)
	defer revoked.Close()
	if st, err := client(revoked.URL, k).Status(context.Background(), "dec-1", dig, "production"); err != nil || st.Valid || st.Status != "revoked" {
		t.Fatalf("revoked must be reported as such: %v %+v", err, st)
	}
	bad := map[string]*httptest.Server{
		"replayed nonce": statusServer(k, func(p map[string]any, _ string) { p["nonce"] = "an-old-nonce-from-yesterday" }, 200),
		"other decision": statusServer(k, func(p map[string]any, _ string) { p["decision_id"] = "dec-2" }, 200),
		"other artifact": statusServer(k, func(p map[string]any, _ string) { p["artifact_digest"] = "sha256:" + strings.Repeat("b", 64) }, 200),
		"other env":      statusServer(k, func(p map[string]any, _ string) { p["environment"] = "staging" }, 200),
		"stale answer": statusServer(k, func(p map[string]any, _ string) {
			p["issued_at"], p["expires_at"] = tnow.Add(-time.Hour).Format(time.RFC3339), tnow.Add(-time.Hour+30*time.Second).Format(time.RFC3339)
		}, 200),
		"future answer":              statusServer(k, func(p map[string]any, _ string) { p["issued_at"] = tnow.Add(time.Hour).Format(time.RFC3339) }, 200),
		"valid but not valid status": statusServer(k, func(p map[string]any, _ string) { p["status"] = "revoked" }, 200),
		"valid with 404":             statusServer(k, nil, 404),
		"signed by other":            statusServer(other, nil, 200),
		"HTTP 500":                   statusServer(k, nil, 500),
	}
	for name, srv := range bad {
		if st, err := client(srv.URL, k).Status(context.Background(), "dec-1", dig, "production"); err == nil && st.Valid {
			t.Errorf("%s: accepted as valid", name)
		}
		srv.Close()
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"decision_id":"dec-1","status":"valid","valid":true,"artifact_digest":"` + dig + `","environment":"production"}`))
	}))
	defer plain.Close()
	if st, err := client(plain.URL, k).Status(context.Background(), "dec-1", dig, "production"); err == nil || st.Valid {
		t.Error("the old unsigned status answer was accepted")
	}
	if st, err := client("http://127.0.0.1:1", k).Status(context.Background(), "dec-1", dig, "production"); err == nil || st.Valid {
		t.Error("an unreachable skgate must not read as valid")
	}
}

func TestStatusNonceIsFreshPerQuestion(t *testing.T) {
	k := newKey(t)
	seen := map[string]bool{}
	srv := statusServer(k, func(p map[string]any, nonce string) { seen[nonce] = true }, 200)
	defer srv.Close()
	c := client(srv.URL, k)
	for i := 0; i < 5; i++ {
		if _, err := c.Status(context.Background(), "dec-1", dig, "production"); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 5 {
		t.Fatalf("nonces repeat: %d distinct in 5 questions", len(seen))
	}
	for n := range seen {
		if len(n) < 16 {
			t.Fatalf("nonce too short: %q", n)
		}
	}
}

func TestCompleteReportsTheReceipt(t *testing.T) {
	k := newKey(t)
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		if r.URL.Path != "/api/v1/execution-authorizations/auth-1/complete" {
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	if err := client(srv.URL, k).Complete(context.Background(), "auth-1", "attempt-1", "SUCCESS", "sha256:r"); err != nil || got["result"] != "SUCCESS" || got["receipt_digest"] != "sha256:r" {
		t.Fatalf("%v %v", err, got)
	}
	if err := client(srv.URL, k).Complete(context.Background(), "auth-9", "attempt-1", "SUCCESS", ""); err == nil {
		t.Fatal("a refused completion must be reported")
	}
}

// ---- Monitor ----

func runMonitor(check func(context.Context) (StatusResult, error), maxFail int, wait time.Duration) (cause error) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	done := make(chan struct{})
	go func() { Monitor(ctx, 5*time.Millisecond, maxFail, check, cancel); close(done) }()
	select {
	case <-done:
	case <-time.After(wait):
		c := context.Cause(ctx) // nil: the monitor let the run continue for the whole wait
		cancel(nil)
		<-done
		return c
	}
	return context.Cause(ctx)
}

func TestMonitorAbortsOnRevocation(t *testing.T) {
	var n atomic.Int32
	cause := runMonitor(func(context.Context) (StatusResult, error) {
		if n.Add(1) < 3 {
			return StatusResult{Valid: true, Status: "valid"}, nil
		}
		return StatusResult{Status: "revoked"}, nil
	}, 3, 2*time.Second)
	if cause == nil || !strings.Contains(cause.Error(), "revoked") {
		t.Fatalf("cause = %v", cause)
	}
}

func TestMonitorAbortsWhenTheDecisionCannotBeConfirmed(t *testing.T) {
	var n atomic.Int32
	cause := runMonitor(func(context.Context) (StatusResult, error) {
		n.Add(1)
		return StatusResult{}, fmt.Errorf("skgate unreachable")
	}, 3, 2*time.Second)
	if cause == nil || !strings.Contains(cause.Error(), "3 times in a row") || n.Load() != 3 {
		t.Fatalf("cause=%v checks=%d", cause, n.Load())
	}
}

func TestMonitorToleratesTransientErrorsAndExpiry(t *testing.T) {
	var n atomic.Int32
	cause := runMonitor(func(context.Context) (StatusResult, error) {
		switch n.Add(1) {
		case 1, 2:
			return StatusResult{}, fmt.Errorf("blip")
		case 3:
			return StatusResult{Valid: true, Status: "valid"}, nil // resets the counter
		case 4, 5:
			return StatusResult{}, fmt.Errorf("blip")
		}
		return StatusResult{Status: "expired"}, nil // the authorization was valid at start; its timeout bounds the run
	}, 3, 150*time.Millisecond)
	if cause != nil {
		t.Fatalf("run aborted although nothing was revoked: %v", cause)
	}
}

func TestMonitorDisabledDoesNothing(t *testing.T) {
	ctx, cancel := context.WithCancelCause(context.Background())
	Monitor(ctx, 0, 3, func(context.Context) (StatusResult, error) { t.Fatal("checked"); return StatusResult{}, nil }, cancel)
	if context.Cause(ctx) != nil {
		t.Fatal("cancelled")
	}
}

// WP4: the abort cause carries the receipt-v2 abort_reason vocabulary and the time of the abort.
func TestMonitorAbortReasons(t *testing.T) {
	for status, want := range map[string]string{"revoked": "revoked", "quarantined": "quarantined", "not-allow": "recheck_failed", "unknown": "recheck_failed", "policy-superseded": "recheck_failed"} {
		cause := runMonitor(func(context.Context) (StatusResult, error) { return StatusResult{Status: status}, nil }, 3, 2*time.Second)
		var ae *AbortError
		if !errors.As(cause, &ae) || ae.Reason != want || ae.At.IsZero() {
			t.Errorf("%s: cause %v", status, cause)
		}
	}
	cause := runMonitor(func(context.Context) (StatusResult, error) { return StatusResult{}, errors.New("unreachable") }, 2, 2*time.Second)
	var ae *AbortError
	if !errors.As(cause, &ae) || ae.Reason != "recheck_unavailable" {
		t.Errorf("unavailable: %v", cause)
	}
}

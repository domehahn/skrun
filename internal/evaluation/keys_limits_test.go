package evaluation

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skrun/internal/policy"
)

// A verification with no trusted key at all refuses before it looks at anything else.
func TestNoTrustedKeyVerifiesNothing(t *testing.T) {
	f := newFx(t)
	e := f.expect()
	e.Keys = policy.KeySet{}
	if _, err := Verify(f.sign(PayloadType, f.payload()), e); err == nil || !strings.Contains(err.Error(), "no trusted evaluation-authorizer key") {
		t.Fatalf("err = %v", err)
	}
}

// A key that was not yet valid (or no longer valid) when the authorization was ISSUED does not vouch for it, even if it is valid now.
func TestKeyMustHaveBeenValidAtIssuance(t *testing.T) {
	f := newFx(t)
	pub := f.priv.Public().(ed25519.PublicKey)
	set := func(notBefore, notAfter time.Time) policy.KeySet {
		k := map[string]any{"key_id": policy.KeyIDOf(pub), "public_key_hex": hex.EncodeToString(pub)}
		if !notBefore.IsZero() {
			k["not_before"] = notBefore.Format(time.RFC3339)
		}
		if !notAfter.IsZero() {
			k["not_after"] = notAfter.Format(time.RFC3339)
		}
		b, _ := json.Marshal(map[string]any{"keys": []any{k}})
		ks, err := policy.ParseKeySet(b)
		if err != nil {
			t.Fatal(err)
		}
		return ks
	}
	e := f.expect()
	p := f.payload() // issued one minute before now
	// valid now, but only since after the authorization was issued
	e.Keys = set(now.Add(-10*time.Second), time.Time{})
	if _, err := Verify(f.sign(PayloadType, p), e); err == nil || !strings.Contains(err.Error(), "not valid when the authorization was issued") {
		t.Fatalf("key not yet valid at issuance: %v", err)
	}
	// a key whose window covers the issuance verifies
	e.Keys = set(now.Add(-time.Hour), time.Time{})
	if _, err := Verify(f.sign(PayloadType, p), e); err != nil {
		t.Fatalf("key valid at issuance: %v", err)
	}
}

// Every lower bound of the limits is enforced as well (a zero limit means "unlimited" to a careless sandbox).
func TestEveryLimitHasALowerBound(t *testing.T) {
	f := newFx(t)
	for _, k := range []string{"timeout_seconds", "max_memory_mb", "max_pids", "max_output_bytes", "max_cpu_seconds", "max_executions"} {
		p := f.payload()
		p["capabilities"].(map[string]any)["limits"].(map[string]any)[k] = 0
		if _, err := Verify(f.sign(PayloadType, p), f.expect()); err == nil || !strings.Contains(err.Error(), "limits") {
			t.Errorf("%s = 0 accepted: %v", k, err)
		}
	}
}
